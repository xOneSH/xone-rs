//! Off-critical-path epoch prover for non-masternode full nodes
//! (`spec/consensus/pq-epoch-prover-hook.md`; XDPoS PQ Consensus v0.5 sections 5.8 and 5.9).
//!
//! Devnet-only, behind the `pq-devnet` feature. Pluggable backend and verifier traits, a bounded
//! job queue, a bounded proof envelope, and the built-in Option B cryptographic PQ-quorum prover
//! and verifier (`OptionBEpochProver` / `OptionBEpochProofVerifier`).
//!
//! The built-in Option B backend binds an epoch transition (`epoch`, `last_block_hash`,
//! `headers_root`, `pq_keys_root`, `prev_epoch_proof_hash`, `sidecar_commitment`,
//! `quorum_cert_count`) to a quorum of real post-quantum validator signatures verified against
//! `PQRegistry` slot 7 (`pq_keys_root`) via 7-level Merkle inclusion proofs and
//! `xone_evm::precompiles::pq_devnet_verify`.
//!
//! The library spawns no threads and does no I/O: the node daemon drives jobs on a low-priority
//! worker pool. Nothing here activates on any live network without a fork-block decision by the
//! owner.
//!
//! Side-channel note: job inputs, envelopes, attestations and proofs are public data; no signing
//! key enters this module.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use alloy_primitives::{keccak256, Address, B256};

use crate::v2::pq_keys_root::{
    verify_inclusion, ActiveKeyLeaf, InclusionProof, PQ_KEYS_ROOT_DEPTH, PQ_KEYS_ROOT_LEAVES,
};

/// Maximum proof bytes in an envelope (512 KiB, matching v0.5 section 5.8 `MaxEpochProofSize`).
pub const MAX_EPOCH_PROOF_BYTES: usize = 512 * 1024;
/// Maximum pending jobs.
pub const MAX_PENDING_EPOCH_JOBS: usize = 16;
/// Maximum QCs in one epoch job.
pub const MAX_QUORUM_CERTS_PER_EPOCH: u32 = 4096;
/// Only supported envelope version.
pub const EPOCH_PROOF_ENVELOPE_VERSION: u8 = 1;
/// Built-in Option B epoch prover scheme ID (cryptographic PQ-quorum epoch proof).
pub const EPOCH_PROVER_OPTION_B_SCHEME_ID: u16 = 0x0102;
/// Option B proof payload format version (v2: real PQ signatures + PQKeysRoot Merkle proofs).
pub const OPTION_B_PROOF_VERSION: u8 = 2;

const OPTION_B_MAGIC: &[u8; 8] = b"XONE-EPB";
const OPTION_B_ATTEST_DOMAIN: &[u8] = b"XDC-PQ-V05-EPOCH-ATTEST-V1";
const OPTION_B_TRANSCRIPT_DOMAIN: &[u8] = b"XDC-PQ-V05-EPOCH-PROOF-OPTB-V2";
const HEADERS_ROOT_DOMAIN: &[u8] = b"XDC-PQ-V05-HEADERS-ROOT-V1";
const SIDECAR_COMMIT_DOMAIN: &[u8] = b"XDC-PQ-V05-SIDECAR-COMMIT-V1";
/// Domain magic for validator Option B epoch attestations carried inside `0xe5` sidecars.
pub const EPOCH_ATTESTATION_SIDECAR_MAGIC: &[u8; 8] = b"XONEATT1";
const SIGNER_BITMAP_BYTES: usize = PQ_KEYS_ROOT_LEAVES / 8;
/// Fixed header size of a v2 Option B proof payload before the attestation records:
/// magic(8) + ver(1) + epoch(8) + qc_count(4) + threshold(2) + att_count(2)
/// + 5*B256(160) + bitmap(16) + transcript(32) = 233 bytes.
const OPTION_B_HEADER_LEN: usize = 8 + 1 + 8 + 4 + 2 + 2 + (5 * 32) + SIGNER_BITMAP_BYTES + 32;
/// Maximum length of a single public key or signature in an attestation record (64 KiB cap).
const MAX_ATTESTATION_FIELD_BYTES: usize = 65_535;

/// Node role as seen by the prover hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeRole {
    /// Active masternode signer: never proves.
    Masternode,
    /// Ordinary full node: may prove.
    FullNode,
}

/// One validator's post-quantum quorum attestation for an epoch transition, proven against
/// `pq_keys_root` (`PQRegistry` slot 7) via a Merkle inclusion proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochQuorumAttestation {
    /// Validator's active PQ key leaf committed under `pq_keys_root`.
    pub leaf: ActiveKeyLeaf,
    /// Merkle inclusion proof of `leaf` in the `PQRegistry` slot-7 tree.
    pub key_proof: InclusionProof,
    /// Post-quantum signature over [`epoch_attestation_digest`] under `leaf.scheme_id`.
    pub signature: Vec<u8>,
}

/// Bounded input of one epoch proof job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochProofInput {
    pub epoch: u64,
    pub last_block_hash: B256,
    pub headers_root: B256,
    pub pq_keys_root: B256,
    pub prev_epoch_proof_hash: B256,
    pub sidecar_commitment: B256,
    pub quorum_cert_count: u32,
    pub quorum_threshold: u16,
    pub attestations: Vec<EpochQuorumAttestation>,
}

/// Bounded proof envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochProofEnvelope {
    pub version: u8,
    pub epoch: u64,
    pub pq_keys_root: B256,
    pub prover_scheme_id: u16,
    pub proof_bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EpochProverError {
    #[error("epoch proving is refused on an active masternode")]
    MasternodeRole,
    #[error("invalid epoch proof job input")]
    BadInput,
    #[error("epoch already queued, running or proved")]
    Duplicate,
    #[error("epoch proof queue is full")]
    QueueFull,
    #[error("no running job for this epoch")]
    NotRunning,
    #[error("unsupported epoch proof envelope version")]
    BadVersion,
    #[error("epoch proof envelope scheme id is zero")]
    BadScheme,
    #[error("epoch proof is empty or exceeds the size cap")]
    BadProofSize,
    #[error("epoch proof envelope does not match the job")]
    BindingMismatch,
    #[error("epoch proof failed verification")]
    VerificationFailed,
    #[error("prover backend failed")]
    BackendFailed,
}

/// Pluggable prover backend, run by the driver off the consensus path.
pub trait EpochProverBackend {
    fn prove(&mut self, input: &EpochProofInput) -> Result<EpochProofEnvelope, EpochProverError>;
}

/// Pluggable cryptographic verifier hook.
pub trait EpochProofVerifier {
    fn verify(&self, envelope: &EpochProofEnvelope, input: &EpochProofInput) -> bool;
}

/// Deterministic, domain-separated commitment over an epoch's canonical block header hashes.
pub fn compute_headers_root(header_hashes: &[B256]) -> B256 {
    if header_hashes.is_empty() {
        return B256::ZERO;
    }
    let mut buf = Vec::with_capacity(HEADERS_ROOT_DOMAIN.len() + 8 + header_hashes.len() * 32);
    buf.extend_from_slice(HEADERS_ROOT_DOMAIN);
    buf.extend_from_slice(
        &u64::try_from(header_hashes.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    for h in header_hashes {
        buf.extend_from_slice(h.as_slice());
    }
    keccak256(&buf)
}

/// Deterministic, domain-separated sidecar commitment for an epoch's canonical header root.
pub fn compute_epoch_sidecar_commitment(
    epoch: u64,
    last_block_hash: B256,
    headers_root: B256,
) -> B256 {
    let mut buf = Vec::with_capacity(SIDECAR_COMMIT_DOMAIN.len() + 8 + 64);
    buf.extend_from_slice(SIDECAR_COMMIT_DOMAIN);
    buf.extend_from_slice(&epoch.to_be_bytes());
    buf.extend_from_slice(last_block_hash.as_slice());
    buf.extend_from_slice(headers_root.as_slice());
    keccak256(&buf)
}

/// Encode a single validator's Option B epoch attestation for `0xe5` sidecar transport:
/// `magic(8) || epoch(8) || candidate(20) || scheme_id(2) || sig_len(4) || signature`.
pub fn encode_epoch_attestation_sidecar(
    epoch: u64,
    candidate: alloy_primitives::Address,
    scheme_id: u16,
    signature: &[u8],
) -> Vec<u8> {
    let sig_len = u32::try_from(signature.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(8 + 8 + 20 + 2 + 4 + signature.len());
    out.extend_from_slice(EPOCH_ATTESTATION_SIDECAR_MAGIC);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(candidate.as_slice());
    out.extend_from_slice(&scheme_id.to_be_bytes());
    out.extend_from_slice(&sig_len.to_be_bytes());
    out.extend_from_slice(signature);
    out
}

/// Strictly decode a validator Option B epoch attestation sidecar payload.
pub fn decode_epoch_attestation_sidecar(
    payload: &[u8],
) -> Option<(u64, alloy_primitives::Address, u16, Vec<u8>)> {
    const HDR_LEN: usize = 8 + 8 + 20 + 2 + 4;
    if payload.len() <= HDR_LEN || &payload[..8] != EPOCH_ATTESTATION_SIDECAR_MAGIC {
        return None;
    }
    let epoch = u64::from_be_bytes(payload[8..16].try_into().ok()?);
    let candidate = alloy_primitives::Address::from_slice(&payload[16..36]);
    let scheme_id = u16::from_be_bytes(payload[36..38].try_into().ok()?);
    let sig_len = usize::try_from(u32::from_be_bytes(payload[38..42].try_into().ok()?)).ok()?;
    if scheme_id == 0 || sig_len == 0 || sig_len > MAX_ATTESTATION_FIELD_BYTES {
        return None;
    }
    if payload.len() != HDR_LEN.checked_add(sig_len)? {
        return None;
    }
    Some((epoch, candidate, scheme_id, payload[HDR_LEN..].to_vec()))
}

/// XDPoS 2.0 strict >2/3 supermajority quorum threshold (`floor(2 * N / 3) + 1`, capped at `N`).
/// Yields 3 of 4, 73 of 108, 1 of 1, and 0 of 0.
pub fn supermajority_quorum(roster_size: usize) -> u16 {
    if roster_size == 0 {
        return 0;
    }
    let q = (roster_size.saturating_mul(2)) / 3 + 1;
    let capped = q.min(roster_size);
    u16::try_from(capped).unwrap_or(u16::MAX)
}

/// Domain-separated 32-byte digest that each quorum validator signs for an epoch transition.
#[allow(clippy::too_many_arguments)]
pub fn epoch_attestation_digest(
    epoch: u64,
    last_block_hash: B256,
    headers_root: B256,
    pq_keys_root: B256,
    prev_epoch_proof_hash: B256,
    sidecar_commitment: B256,
    quorum_cert_count: u32,
) -> B256 {
    let mut pre = Vec::with_capacity(OPTION_B_ATTEST_DOMAIN.len() + 8 + 5 * 32 + 4);
    pre.extend_from_slice(OPTION_B_ATTEST_DOMAIN);
    pre.extend_from_slice(&epoch.to_be_bytes());
    pre.extend_from_slice(last_block_hash.as_slice());
    pre.extend_from_slice(headers_root.as_slice());
    pre.extend_from_slice(pq_keys_root.as_slice());
    pre.extend_from_slice(prev_epoch_proof_hash.as_slice());
    pre.extend_from_slice(sidecar_commitment.as_slice());
    pre.extend_from_slice(&quorum_cert_count.to_be_bytes());
    keccak256(&pre)
}

impl EpochProofInput {
    pub fn validate(&self) -> Result<(), EpochProverError> {
        if self.pq_keys_root.is_zero()
            || self.last_block_hash.is_zero()
            || self.headers_root.is_zero()
            || self.quorum_cert_count == 0
            || self.quorum_cert_count > MAX_QUORUM_CERTS_PER_EPOCH
            || self.quorum_threshold == 0
            || usize::from(self.quorum_threshold) > PQ_KEYS_ROOT_LEAVES
        {
            return Err(EpochProverError::BadInput);
        }
        Ok(())
    }

    pub fn attestation_digest(&self) -> B256 {
        epoch_attestation_digest(
            self.epoch,
            self.last_block_hash,
            self.headers_root,
            self.pq_keys_root,
            self.prev_epoch_proof_hash,
            self.sidecar_commitment,
            self.quorum_cert_count,
        )
    }
}

impl EpochProofEnvelope {
    /// Structural checks only; no cryptographic claim.
    pub fn check_structure(&self) -> Result<(), EpochProverError> {
        if self.version != EPOCH_PROOF_ENVELOPE_VERSION {
            return Err(EpochProverError::BadVersion);
        }
        if self.prover_scheme_id == 0 {
            return Err(EpochProverError::BadScheme);
        }
        if self.proof_bytes.is_empty() || self.proof_bytes.len() > MAX_EPOCH_PROOF_BYTES {
            return Err(EpochProverError::BadProofSize);
        }
        Ok(())
    }

    /// Structural checks plus binding to `input` (epoch and PQKeysRoot).
    pub fn check_binding(&self, input: &EpochProofInput) -> Result<(), EpochProverError> {
        self.check_structure()?;
        if self.epoch != input.epoch || self.pq_keys_root != input.pq_keys_root {
            return Err(EpochProverError::BindingMismatch);
        }
        Ok(())
    }
}

/// Result of completing a job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Completion {
    /// Verified proof for the epoch.
    Proved(EpochProofEnvelope),
    /// The job was cancelled because a peer proof was accepted; result discarded.
    Cancelled,
}

/// Bounded, deterministic scheduler state.
#[derive(Clone, Debug)]
pub struct EpochProverQueue {
    role: NodeRole,
    pending: VecDeque<EpochProofInput>,
    running: BTreeMap<u64, EpochProofInput>,
    cancelled: BTreeSet<u64>,
    proved: BTreeSet<u64>,
    max_pending: usize,
}

impl EpochProverQueue {
    pub fn new(role: NodeRole) -> Self {
        Self {
            role,
            pending: VecDeque::new(),
            running: BTreeMap::new(),
            cancelled: BTreeSet::new(),
            proved: BTreeSet::new(),
            max_pending: MAX_PENDING_EPOCH_JOBS,
        }
    }

    pub fn set_role(&mut self, role: NodeRole) {
        self.role = role;
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn running_len(&self) -> usize {
        self.running.len()
    }

    pub fn is_proved(&self, epoch: u64) -> bool {
        self.proved.contains(&epoch)
    }

    fn contains(&self, epoch: u64) -> bool {
        self.pending.iter().any(|j| j.epoch == epoch) || self.running.contains_key(&epoch)
    }

    /// Enqueue a job on a non-masternode full node.
    pub fn enqueue(&mut self, input: EpochProofInput) -> Result<(), EpochProverError> {
        if self.role == NodeRole::Masternode {
            return Err(EpochProverError::MasternodeRole);
        }
        input.validate()?;
        if self.contains(input.epoch) || self.proved.contains(&input.epoch) {
            return Err(EpochProverError::Duplicate);
        }
        if self.pending.len() >= self.max_pending {
            return Err(EpochProverError::QueueFull);
        }
        self.cancelled.remove(&input.epoch);
        self.pending.push_back(input);
        Ok(())
    }

    /// Take the oldest pending job for the driver's worker.
    pub fn start_next(&mut self) -> Result<Option<EpochProofInput>, EpochProverError> {
        if self.role == NodeRole::Masternode {
            return Err(EpochProverError::MasternodeRole);
        }
        let Some(job) = self.pending.pop_front() else {
            return Ok(None);
        };
        self.running.insert(job.epoch, job.clone());
        Ok(Some(job))
    }

    /// An accepted proof for `epoch` arrived from peers: drop pending or running work for it.
    /// Returns true when local work was cancelled.
    pub fn peer_proof_accepted(&mut self, epoch: u64) -> bool {
        let before = self.pending.len();
        self.pending.retain(|j| j.epoch != epoch);
        let mut cancelled = self.pending.len() != before;
        if self.running.remove(&epoch).is_some() {
            self.cancelled.insert(epoch);
            cancelled = true;
        }
        self.proved.insert(epoch);
        cancelled
    }

    /// Finish a running job with the backend output, checking structure, binding and `verifier`.
    pub fn complete(
        &mut self,
        epoch: u64,
        result: Result<EpochProofEnvelope, EpochProverError>,
        verifier: &dyn EpochProofVerifier,
    ) -> Result<Completion, EpochProverError> {
        if self.cancelled.remove(&epoch) {
            return Ok(Completion::Cancelled);
        }
        let Some(input) = self.running.remove(&epoch) else {
            return Err(EpochProverError::NotRunning);
        };
        let envelope = result?;
        envelope.check_binding(&input)?;
        if !verifier.verify(&envelope, &input) {
            return Err(EpochProverError::VerificationFailed);
        }
        self.proved.insert(epoch);
        Ok(Completion::Proved(envelope))
    }
}

/// Decoded header fields of an Option B v2 epoch proof payload.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OptionBHeader {
    epoch: u64,
    quorum_cert_count: u32,
    quorum_threshold: u16,
    attestation_count: u16,
    last_block_hash: B256,
    headers_root: B256,
    pq_keys_root: B256,
    prev_epoch_proof_hash: B256,
    sidecar_commitment: B256,
    signer_bitmap: [u8; SIGNER_BITMAP_BYTES],
    transcript_hash: B256,
}

fn encode_attestation(
    att: &EpochQuorumAttestation,
    out: &mut Vec<u8>,
) -> Result<(), EpochProverError> {
    if att.key_proof.index >= PQ_KEYS_ROOT_LEAVES
        || att.leaf.active_pk.is_empty()
        || att.leaf.active_pk.len() > MAX_ATTESTATION_FIELD_BYTES
        || att.signature.is_empty()
        || att.signature.len() > MAX_ATTESTATION_FIELD_BYTES
    {
        return Err(EpochProverError::BadInput);
    }
    let pk_len = u16::try_from(att.leaf.active_pk.len()).map_err(|_| EpochProverError::BadInput)?;
    let sig_len = u16::try_from(att.signature.len()).map_err(|_| EpochProverError::BadInput)?;
    out.extend_from_slice(att.leaf.candidate.as_slice());
    out.extend_from_slice(&att.leaf.scheme_id.to_be_bytes());
    let idx_u8 = u8::try_from(att.key_proof.index).map_err(|_| EpochProverError::BadInput)?;
    out.push(idx_u8);
    for sib in &att.key_proof.siblings {
        out.extend_from_slice(sib.as_slice());
    }
    out.extend_from_slice(&pk_len.to_be_bytes());
    out.extend_from_slice(&att.leaf.active_pk);
    out.extend_from_slice(&sig_len.to_be_bytes());
    out.extend_from_slice(&att.signature);
    Ok(())
}

fn decode_attestation(buf: &[u8], cursor: &mut usize) -> Option<EpochQuorumAttestation> {
    let fixed = 20 + 2 + 1 + (PQ_KEYS_ROOT_DEPTH * 32) + 2;
    if buf.len().checked_sub(*cursor)? < fixed {
        return None;
    }
    let candidate = Address::from_slice(&buf[*cursor..*cursor + 20]);
    *cursor += 20;
    let scheme_id = u16::from_be_bytes([buf[*cursor], buf[*cursor + 1]]);
    *cursor += 2;
    let index = usize::from(buf[*cursor]);
    *cursor += 1;
    if index >= PQ_KEYS_ROOT_LEAVES || scheme_id == 0 {
        return None;
    }
    let mut siblings = [B256::ZERO; PQ_KEYS_ROOT_DEPTH];
    for sib in &mut siblings {
        *sib = B256::from_slice(&buf[*cursor..*cursor + 32]);
        *cursor += 32;
    }
    let pk_len = usize::from(u16::from_be_bytes([buf[*cursor], buf[*cursor + 1]]));
    *cursor += 2;
    if pk_len == 0 || buf.len().checked_sub(*cursor)? < pk_len + 2 {
        return None;
    }
    let active_pk = buf[*cursor..*cursor + pk_len].to_vec();
    *cursor += pk_len;
    let sig_len = usize::from(u16::from_be_bytes([buf[*cursor], buf[*cursor + 1]]));
    *cursor += 2;
    if sig_len == 0 || buf.len().checked_sub(*cursor)? < sig_len {
        return None;
    }
    let signature = buf[*cursor..*cursor + sig_len].to_vec();
    *cursor += sig_len;
    Some(EpochQuorumAttestation {
        leaf: ActiveKeyLeaf {
            candidate,
            scheme_id,
            active_pk,
        },
        key_proof: InclusionProof { index, siblings },
        signature,
    })
}

fn compute_transcript_hash(header_without_transcript: &[u8], encoded_attestations: &[u8]) -> B256 {
    let att_hash = keccak256(encoded_attestations);
    let mut pre =
        Vec::with_capacity(OPTION_B_TRANSCRIPT_DOMAIN.len() + header_without_transcript.len() + 32);
    pre.extend_from_slice(OPTION_B_TRANSCRIPT_DOMAIN);
    pre.extend_from_slice(header_without_transcript);
    pre.extend_from_slice(att_hash.as_slice());
    keccak256(&pre)
}

#[cfg(feature = "pq-devnet")]
fn verify_pq_signature(scheme_id: u16, pk: &[u8], digest: &[u8], sig: &[u8]) -> bool {
    xone_evm::precompiles::pq_devnet_verify(scheme_id, pk, digest, sig)
}

#[cfg(not(feature = "pq-devnet"))]
fn verify_pq_signature(_scheme_id: u16, _pk: &[u8], _digest: &[u8], _sig: &[u8]) -> bool {
    false
}

fn verify_attestations_and_bitmap(
    pq_keys_root: B256,
    digest: B256,
    quorum_threshold: u16,
    attestations: &[EpochQuorumAttestation],
    require_strict_order: bool,
) -> Option<[u8; SIGNER_BITMAP_BYTES]> {
    if quorum_threshold == 0
        || usize::from(quorum_threshold) > PQ_KEYS_ROOT_LEAVES
        || attestations.len() < usize::from(quorum_threshold)
        || attestations.len() > PQ_KEYS_ROOT_LEAVES
    {
        return None;
    }
    let mut bitmap = [0u8; SIGNER_BITMAP_BYTES];
    let mut seen_candidates = BTreeSet::new();
    let mut prev_index: Option<usize> = None;

    for att in attestations {
        let idx = att.key_proof.index;
        if idx >= PQ_KEYS_ROOT_LEAVES {
            return None;
        }
        if require_strict_order {
            if let Some(prev) = prev_index {
                if idx <= prev {
                    return None;
                }
            }
            prev_index = Some(idx);
        }
        let byte_idx = idx / 8;
        let bit_mask = 1u8 << (idx % 8);
        if (bitmap[byte_idx] & bit_mask) != 0 {
            return None;
        }
        if !seen_candidates.insert(att.leaf.candidate) {
            return None;
        }
        // 1. Merkle inclusion proof against PQRegistry slot-7 PQKeysRoot.
        if !verify_inclusion(pq_keys_root, &att.leaf, &att.key_proof) {
            return None;
        }
        // 2. Real post-quantum signature verification over the epoch transition digest.
        if !verify_pq_signature(
            att.leaf.scheme_id,
            &att.leaf.active_pk,
            digest.as_slice(),
            &att.signature,
        ) {
            return None;
        }
        bitmap[byte_idx] |= bit_mask;
    }

    if seen_candidates.len() < usize::from(quorum_threshold) {
        return None;
    }
    Some(bitmap)
}

fn decode_option_b_header(b: &[u8]) -> Option<OptionBHeader> {
    if b.len() < OPTION_B_HEADER_LEN || &b[0..8] != OPTION_B_MAGIC {
        return None;
    }
    if b[8] != OPTION_B_PROOF_VERSION {
        return None;
    }
    let epoch = u64::from_be_bytes(b[9..17].try_into().ok()?);
    let quorum_cert_count = u32::from_be_bytes(b[17..21].try_into().ok()?);
    let quorum_threshold = u16::from_be_bytes(b[21..23].try_into().ok()?);
    let attestation_count = u16::from_be_bytes(b[23..25].try_into().ok()?);
    let last_block_hash = B256::from_slice(&b[25..57]);
    let headers_root = B256::from_slice(&b[57..89]);
    let pq_keys_root = B256::from_slice(&b[89..121]);
    let prev_epoch_proof_hash = B256::from_slice(&b[121..153]);
    let sidecar_commitment = B256::from_slice(&b[153..185]);
    let mut signer_bitmap = [0u8; SIGNER_BITMAP_BYTES];
    signer_bitmap.copy_from_slice(&b[185..201]);
    let transcript_hash = B256::from_slice(&b[201..233]);
    Some(OptionBHeader {
        epoch,
        quorum_cert_count,
        quorum_threshold,
        attestation_count,
        last_block_hash,
        headers_root,
        pq_keys_root,
        prev_epoch_proof_hash,
        sidecar_commitment,
        signer_bitmap,
        transcript_hash,
    })
}

/// Concrete Option B epoch prover backend for non-masternode full nodes (`0xe6`-`0xe8`).
///
/// Verifies every validator's Merkle inclusion proof against `pq_keys_root` and real PQ
/// signature over `epoch_attestation_digest`, enforces distinct signers and `quorum_threshold`,
/// and emits a canonical, self-contained v2 Option B epoch proof envelope.
#[derive(Clone, Copy, Debug, Default)]
pub struct OptionBEpochProver;

impl EpochProverBackend for OptionBEpochProver {
    fn prove(&mut self, input: &EpochProofInput) -> Result<EpochProofEnvelope, EpochProverError> {
        input.validate()?;
        if input.attestations.len() < usize::from(input.quorum_threshold)
            || input.attestations.len() > PQ_KEYS_ROOT_LEAVES
        {
            return Err(EpochProverError::BadInput);
        }

        // Canonicalize by leaf index ascending so proof output is deterministic.
        let mut sorted = input.attestations.clone();
        sorted.sort_by_key(|a| a.key_proof.index);

        let digest = input.attestation_digest();
        let bitmap = verify_attestations_and_bitmap(
            input.pq_keys_root,
            digest,
            input.quorum_threshold,
            &sorted,
            true,
        )
        .ok_or(EpochProverError::VerificationFailed)?;

        let mut encoded_attestations = Vec::new();
        for att in &sorted {
            encode_attestation(att, &mut encoded_attestations)?;
        }

        let att_count = u16::try_from(sorted.len()).map_err(|_| EpochProverError::BadInput)?;
        let total_len = OPTION_B_HEADER_LEN + encoded_attestations.len();
        if total_len > MAX_EPOCH_PROOF_BYTES {
            return Err(EpochProverError::BadProofSize);
        }

        let mut proof_bytes = Vec::with_capacity(total_len);
        proof_bytes.extend_from_slice(OPTION_B_MAGIC);
        proof_bytes.push(OPTION_B_PROOF_VERSION);
        proof_bytes.extend_from_slice(&input.epoch.to_be_bytes());
        proof_bytes.extend_from_slice(&input.quorum_cert_count.to_be_bytes());
        proof_bytes.extend_from_slice(&input.quorum_threshold.to_be_bytes());
        proof_bytes.extend_from_slice(&att_count.to_be_bytes());
        proof_bytes.extend_from_slice(input.last_block_hash.as_slice());
        proof_bytes.extend_from_slice(input.headers_root.as_slice());
        proof_bytes.extend_from_slice(input.pq_keys_root.as_slice());
        proof_bytes.extend_from_slice(input.prev_epoch_proof_hash.as_slice());
        proof_bytes.extend_from_slice(input.sidecar_commitment.as_slice());
        proof_bytes.extend_from_slice(&bitmap);
        let transcript = compute_transcript_hash(&proof_bytes, &encoded_attestations);
        proof_bytes.extend_from_slice(transcript.as_slice());
        proof_bytes.extend_from_slice(&encoded_attestations);

        Ok(EpochProofEnvelope {
            version: EPOCH_PROOF_ENVELOPE_VERSION,
            epoch: input.epoch,
            pq_keys_root: input.pq_keys_root,
            prover_scheme_id: EPOCH_PROVER_OPTION_B_SCHEME_ID,
            proof_bytes,
        })
    }
}

/// Cryptographic verifier for [`OptionBEpochProver`] envelopes and `0xe8` wire epoch proofs.
#[derive(Clone, Copy, Debug, Default)]
pub struct OptionBEpochProofVerifier;

impl OptionBEpochProofVerifier {
    /// Standalone cryptographic verification of an Option B v2 proof payload directly from the
    /// v0.5 section 5.8 wire fields (`epoch`, `last_block_hash`, `headers_root`,
    /// `pq_keys_root`) and the local minimum quorum threshold `min_quorum`.
    pub fn verify_wire_proof(
        &self,
        epoch: u64,
        last_block_hash: B256,
        headers_root: B256,
        pq_keys_root: B256,
        min_quorum: u16,
        proof_bytes: &[u8],
    ) -> bool {
        if proof_bytes.is_empty()
            || proof_bytes.len() > MAX_EPOCH_PROOF_BYTES
            || pq_keys_root.is_zero()
            || last_block_hash.is_zero()
            || headers_root.is_zero()
            || min_quorum == 0
            || usize::from(min_quorum) > PQ_KEYS_ROOT_LEAVES
        {
            return false;
        }
        let Some(hdr) = decode_option_b_header(proof_bytes) else {
            return false;
        };
        if hdr.epoch != epoch
            || hdr.last_block_hash != last_block_hash
            || hdr.headers_root != headers_root
            || hdr.pq_keys_root != pq_keys_root
            || hdr.quorum_cert_count == 0
            || hdr.quorum_cert_count > MAX_QUORUM_CERTS_PER_EPOCH
            || hdr.quorum_threshold < min_quorum
            || usize::from(hdr.quorum_threshold) > PQ_KEYS_ROOT_LEAVES
            || hdr.attestation_count < hdr.quorum_threshold
            || usize::from(hdr.attestation_count) > PQ_KEYS_ROOT_LEAVES
        {
            return false;
        }

        let att_slice = &proof_bytes[OPTION_B_HEADER_LEN..];
        let expected_transcript = compute_transcript_hash(&proof_bytes[..201], att_slice);
        if hdr.transcript_hash != expected_transcript {
            return false;
        }

        let mut cursor = 0usize;
        let mut attestations = Vec::with_capacity(usize::from(hdr.attestation_count));
        for _ in 0..hdr.attestation_count {
            let Some(att) = decode_attestation(att_slice, &mut cursor) else {
                return false;
            };
            attestations.push(att);
        }
        // Strict canonical decoding: no trailing bytes allowed.
        if cursor != att_slice.len() {
            return false;
        }

        let digest = epoch_attestation_digest(
            hdr.epoch,
            hdr.last_block_hash,
            hdr.headers_root,
            hdr.pq_keys_root,
            hdr.prev_epoch_proof_hash,
            hdr.sidecar_commitment,
            hdr.quorum_cert_count,
        );
        let Some(bitmap) = verify_attestations_and_bitmap(
            hdr.pq_keys_root,
            digest,
            hdr.quorum_threshold,
            &attestations,
            true,
        ) else {
            return false;
        };
        bitmap == hdr.signer_bitmap
    }
}

impl EpochProofVerifier for OptionBEpochProofVerifier {
    fn verify(&self, envelope: &EpochProofEnvelope, input: &EpochProofInput) -> bool {
        if envelope.check_binding(input).is_err() {
            return false;
        }
        if envelope.prover_scheme_id != EPOCH_PROVER_OPTION_B_SCHEME_ID {
            return false;
        }
        let Some(hdr) = decode_option_b_header(&envelope.proof_bytes) else {
            return false;
        };
        if hdr.quorum_cert_count != input.quorum_cert_count
            || hdr.quorum_threshold != input.quorum_threshold
            || hdr.prev_epoch_proof_hash != input.prev_epoch_proof_hash
            || hdr.sidecar_commitment != input.sidecar_commitment
        {
            return false;
        }
        self.verify_wire_proof(
            input.epoch,
            input.last_block_hash,
            input.headers_root,
            input.pq_keys_root,
            input.quorum_threshold,
            &envelope.proof_bytes,
        )
    }
}

/// Test-only deterministic stub backend. It produces a fixed byte pattern and makes **no**
/// claim about cryptographic soundness.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub struct StubBackend;

#[cfg(test)]
impl EpochProverBackend for StubBackend {
    fn prove(&mut self, input: &EpochProofInput) -> Result<EpochProofEnvelope, EpochProverError> {
        Ok(EpochProofEnvelope {
            version: EPOCH_PROOF_ENVELOPE_VERSION,
            epoch: input.epoch,
            pq_keys_root: input.pq_keys_root,
            prover_scheme_id: 1,
            proof_bytes: input.sidecar_commitment.as_slice().to_vec(),
        })
    }
}

/// Test-only stub verifier: accepts a stub proof that echoes the sidecar commitment.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub struct StubVerifier;

#[cfg(test)]
impl EpochProofVerifier for StubVerifier {
    fn verify(&self, envelope: &EpochProofEnvelope, input: &EpochProofInput) -> bool {
        envelope.proof_bytes == input.sidecar_commitment.as_slice()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "pq-devnet")]
    use crate::v2::hybrid::ML_DSA_65;
    #[cfg(feature = "pq-devnet")]
    use crate::v2::pq_keys_root::{pq_keys_root, prove_inclusion};
    #[cfg(feature = "pq-devnet")]
    use fips204::ml_dsa_65;
    #[cfg(feature = "pq-devnet")]
    use fips204::traits::{KeyGen, SerDes, Signer};
    #[cfg(feature = "pq-devnet")]
    use std::time::Instant;

    fn job(epoch: u64) -> EpochProofInput {
        EpochProofInput {
            epoch,
            last_block_hash: B256::repeat_byte(0x11),
            headers_root: compute_headers_root(&[B256::repeat_byte(0x10), B256::repeat_byte(0x11)]),
            pq_keys_root: B256::repeat_byte(0xa0),
            prev_epoch_proof_hash: B256::ZERO,
            sidecar_commitment: B256::repeat_byte(0xc0),
            quorum_cert_count: 900,
            quorum_threshold: 3,
            attestations: Vec::new(),
        }
    }

    #[cfg(feature = "pq-devnet")]
    fn mldsa65_roster(count: usize) -> (B256, Vec<(ActiveKeyLeaf, ml_dsa_65::PrivateKey)>) {
        let mut pairs = Vec::with_capacity(count);
        for i in 0..count {
            let mut seed = [0u8; 32];
            seed[0] = u8::try_from(i + 1).unwrap();
            seed[31] = 0x55;
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
            let mut addr = [0u8; 20];
            addr[19] = u8::try_from(i + 1).unwrap();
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
        (root, pairs)
    }

    #[cfg(feature = "pq-devnet")]
    fn signed_epoch_job(epoch: u64, roster_size: usize, signer_count: usize) -> EpochProofInput {
        let (root, pairs) = mldsa65_roster(roster_size);
        let leaves: Vec<ActiveKeyLeaf> = pairs.iter().map(|(l, _)| l.clone()).collect();
        let last_block_hash = B256::repeat_byte(0x42);
        let headers_root = compute_headers_root(&[
            B256::repeat_byte(0x40),
            B256::repeat_byte(0x41),
            last_block_hash,
        ]);
        let prev_epoch_proof_hash = B256::repeat_byte(0x09);
        let sidecar_commitment = B256::repeat_byte(0xc0);
        let quorum_cert_count = 900;
        let quorum_threshold = supermajority_quorum(roster_size);
        let digest = epoch_attestation_digest(
            epoch,
            last_block_hash,
            headers_root,
            root,
            prev_epoch_proof_hash,
            sidecar_commitment,
            quorum_cert_count,
        );
        let mut attestations = Vec::with_capacity(signer_count);
        for (leaf, sk) in pairs.iter().take(signer_count) {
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
        EpochProofInput {
            epoch,
            last_block_hash,
            headers_root,
            pq_keys_root: root,
            prev_epoch_proof_hash,
            sidecar_commitment,
            quorum_cert_count,
            quorum_threshold,
            attestations,
        }
    }

    fn run_one(q: &mut EpochProverQueue) -> (u64, Result<EpochProofEnvelope, EpochProverError>) {
        let mut backend = StubBackend;
        let j = q.start_next().unwrap().expect("a pending job");
        (j.epoch, backend.prove(&j))
    }

    #[test]
    fn masternode_role_refuses_enqueue_and_start() {
        let mut q = EpochProverQueue::new(NodeRole::Masternode);
        assert_eq!(q.enqueue(job(1)), Err(EpochProverError::MasternodeRole));
        assert_eq!(q.start_next(), Err(EpochProverError::MasternodeRole));
        let mut q = EpochProverQueue::new(NodeRole::FullNode);
        q.enqueue(job(1)).unwrap();
        q.set_role(NodeRole::Masternode);
        assert_eq!(q.start_next(), Err(EpochProverError::MasternodeRole));
        assert_eq!(q.pending_len(), 1);
    }

    #[test]
    fn full_node_enqueue_dedup_and_complete() {
        let mut q = EpochProverQueue::new(NodeRole::FullNode);
        q.enqueue(job(5)).unwrap();
        assert_eq!(q.enqueue(job(5)), Err(EpochProverError::Duplicate));
        q.enqueue(job(6)).unwrap();
        let (e, r) = run_one(&mut q);
        assert_eq!(e, 5);
        assert_eq!(q.enqueue(job(5)), Err(EpochProverError::Duplicate));
        let done = q.complete(e, r, &StubVerifier).unwrap();
        let Completion::Proved(env) = done else {
            panic!("proof expected")
        };
        assert_eq!(env.epoch, 5);
        assert!(q.is_proved(5));
        assert_eq!(q.enqueue(job(5)), Err(EpochProverError::Duplicate));
        assert_eq!(
            q.complete(5, Err(EpochProverError::BackendFailed), &StubVerifier),
            Err(EpochProverError::NotRunning)
        );
        assert_eq!(q.start_next().unwrap().map(|j| j.epoch), Some(6));
        assert_eq!(q.start_next().unwrap(), None);
    }

    #[test]
    fn peer_proof_cancels_pending_and_running_jobs() {
        let mut q = EpochProverQueue::new(NodeRole::FullNode);
        q.enqueue(job(7)).unwrap();
        q.enqueue(job(8)).unwrap();
        assert!(q.peer_proof_accepted(8));
        assert_eq!(q.pending_len(), 1);
        let (e, r) = run_one(&mut q);
        assert_eq!(e, 7);
        assert!(q.peer_proof_accepted(7));
        assert_eq!(q.complete(7, r, &StubVerifier), Ok(Completion::Cancelled));
        assert!(q.is_proved(7) && q.is_proved(8));
        assert!(!q.peer_proof_accepted(9));
        assert_eq!(q.enqueue(job(7)), Err(EpochProverError::Duplicate));
    }

    #[test]
    fn queue_cap_and_bad_inputs() {
        let mut q = EpochProverQueue::new(NodeRole::FullNode);
        for e in 0..MAX_PENDING_EPOCH_JOBS {
            q.enqueue(job(u64::try_from(e).unwrap_or(0))).unwrap();
        }
        assert_eq!(q.enqueue(job(100)), Err(EpochProverError::QueueFull));
        let mut bad = job(200);
        bad.pq_keys_root = B256::ZERO;
        assert_eq!(q.enqueue(bad), Err(EpochProverError::BadInput));
        let mut bad = job(201);
        bad.quorum_cert_count = 0;
        assert_eq!(q.enqueue(bad), Err(EpochProverError::BadInput));
        let mut bad = job(202);
        bad.quorum_cert_count = MAX_QUORUM_CERTS_PER_EPOCH + 1;
        assert_eq!(q.enqueue(bad), Err(EpochProverError::BadInput));
        let mut bad = job(203);
        bad.last_block_hash = B256::ZERO;
        assert_eq!(q.enqueue(bad), Err(EpochProverError::BadInput));
        let mut bad = job(204);
        bad.headers_root = B256::ZERO;
        assert_eq!(q.enqueue(bad), Err(EpochProverError::BadInput));
        let mut bad = job(205);
        bad.quorum_threshold = 0;
        assert_eq!(q.enqueue(bad), Err(EpochProverError::BadInput));
    }

    #[test]
    fn oversize_malformed_and_unbound_proofs_are_rejected() {
        let input = job(3);
        let mut backend = StubBackend;
        let good = backend.prove(&input).unwrap();
        assert_eq!(good.check_binding(&input), Ok(()));

        let mut e = good.clone();
        e.proof_bytes = vec![0; MAX_EPOCH_PROOF_BYTES + 1];
        assert_eq!(e.check_structure(), Err(EpochProverError::BadProofSize));
        let mut e = good.clone();
        e.proof_bytes.clear();
        assert_eq!(e.check_structure(), Err(EpochProverError::BadProofSize));
        let mut e = good.clone();
        e.version = 2;
        assert_eq!(e.check_structure(), Err(EpochProverError::BadVersion));
        let mut e = good.clone();
        e.prover_scheme_id = 0;
        assert_eq!(e.check_structure(), Err(EpochProverError::BadScheme));

        let mut e = good.clone();
        e.pq_keys_root = B256::repeat_byte(0xa1);
        assert_eq!(
            e.check_binding(&input),
            Err(EpochProverError::BindingMismatch)
        );
        let mut e = good.clone();
        e.epoch = 4;
        assert_eq!(
            e.check_binding(&input),
            Err(EpochProverError::BindingMismatch)
        );

        let mut q = EpochProverQueue::new(NodeRole::FullNode);
        q.enqueue(input.clone()).unwrap();
        q.start_next().unwrap();
        let mut e = good.clone();
        e.pq_keys_root = B256::repeat_byte(0xa1);
        assert_eq!(
            q.complete(3, Ok(e), &StubVerifier),
            Err(EpochProverError::BindingMismatch)
        );
        q.enqueue(input.clone()).unwrap();
        q.start_next().unwrap();
        let mut e = good.clone();
        e.proof_bytes = vec![1; 32];
        assert_eq!(
            q.complete(3, Ok(e), &StubVerifier),
            Err(EpochProverError::VerificationFailed)
        );
        q.enqueue(input).unwrap();
        q.start_next().unwrap();
        assert_eq!(
            q.complete(3, Err(EpochProverError::BackendFailed), &StubVerifier),
            Err(EpochProverError::BackendFailed)
        );
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn option_b_real_mldsa65_quorum_roundtrip_and_negative_cases() {
        // 4-validator roster (quorum = 3), all 3 real ML-DSA-65 signers
        let input = signed_epoch_job(42, 4, 3);
        let mut prover = OptionBEpochProver;
        let verifier = OptionBEpochProofVerifier;

        let t0 = Instant::now();
        let env = prover.prove(&input).unwrap();
        let prove_us = t0.elapsed().as_micros();

        assert_eq!(env.prover_scheme_id, EPOCH_PROVER_OPTION_B_SCHEME_ID);
        assert!(env.proof_bytes.len() > OPTION_B_HEADER_LEN);
        assert!(env.proof_bytes.len() <= MAX_EPOCH_PROOF_BYTES);

        let t1 = Instant::now();
        assert!(verifier.verify(&env, &input));
        let verify_us = t1.elapsed().as_micros();

        // Standalone wire verification (what 0xe8 relay step 4 runs)
        assert!(verifier.verify_wire_proof(
            input.epoch,
            input.last_block_hash,
            input.headers_root,
            input.pq_keys_root,
            input.quorum_threshold,
            &env.proof_bytes,
        ));
        eprintln!(
            "OptionB ML-DSA-65 3-of-4 proof: {} bytes, prove={} us, verify={} us",
            env.proof_bytes.len(),
            prove_us,
            verify_us
        );

        // Negative 1: wrong epoch
        let mut wrong_epoch = input.clone();
        wrong_epoch.epoch = 43;
        assert!(!verifier.verify(&env, &wrong_epoch));
        assert!(!verifier.verify_wire_proof(
            43,
            input.last_block_hash,
            input.headers_root,
            input.pq_keys_root,
            input.quorum_threshold,
            &env.proof_bytes,
        ));

        // Negative 2: mismatched pq_keys_root
        assert!(!verifier.verify_wire_proof(
            input.epoch,
            input.last_block_hash,
            input.headers_root,
            B256::repeat_byte(0xff),
            input.quorum_threshold,
            &env.proof_bytes,
        ));

        // Negative 3: mismatched headers_root or last_block_hash
        assert!(!verifier.verify_wire_proof(
            input.epoch,
            B256::repeat_byte(0xee),
            input.headers_root,
            input.pq_keys_root,
            input.quorum_threshold,
            &env.proof_bytes,
        ));
        assert!(!verifier.verify_wire_proof(
            input.epoch,
            input.last_block_hash,
            B256::repeat_byte(0xdd),
            input.pq_keys_root,
            input.quorum_threshold,
            &env.proof_bytes,
        ));

        // Negative 4: tampered proof byte (signature bit flip)
        let mut tampered = env.clone();
        let last = tampered.proof_bytes.len() - 1;
        tampered.proof_bytes[last] ^= 0x01;
        assert!(!verifier.verify(&tampered, &input));

        // Negative 5: trailing garbage bytes rejected
        let mut trailing = env.clone();
        trailing.proof_bytes.push(0x00);
        assert!(!verifier.verify(&trailing, &input));

        // Negative 6: verifier demands higher quorum than proof carries
        assert!(!verifier.verify_wire_proof(
            input.epoch,
            input.last_block_hash,
            input.headers_root,
            input.pq_keys_root,
            4,
            &env.proof_bytes,
        ));

        // Negative 7: prover refuses insufficient quorum (< 3 of 4)
        let under_quorum = signed_epoch_job(42, 4, 2);
        assert_eq!(prover.prove(&under_quorum), Err(EpochProverError::BadInput));

        // Negative 8: prover refuses bad PQ signature
        let mut bad_sig = input.clone();
        bad_sig.attestations[0].signature[10] ^= 0x80;
        assert_eq!(
            prover.prove(&bad_sig),
            Err(EpochProverError::VerificationFailed)
        );

        // Negative 9: prover refuses duplicate signer
        let mut dup = input.clone();
        dup.attestations[2] = dup.attestations[0].clone();
        assert_eq!(
            prover.prove(&dup),
            Err(EpochProverError::VerificationFailed)
        );

        // Negative 10: prover refuses invalid Merkle inclusion proof
        let mut bad_merkle = input.clone();
        bad_merkle.attestations[1].key_proof.siblings[0] = B256::repeat_byte(0x99);
        assert_eq!(
            prover.prove(&bad_merkle),
            Err(EpochProverError::VerificationFailed)
        );
    }

    #[test]
    fn supermajority_quorum_matches_xdpos_thresholds() {
        assert_eq!(supermajority_quorum(0), 0);
        assert_eq!(supermajority_quorum(1), 1);
        assert_eq!(supermajority_quorum(4), 3);
        assert_eq!(supermajority_quorum(108), 73);
    }

    #[test]
    fn epoch_attestation_sidecar_roundtrip_and_strict_decode() {
        let candidate = alloy_primitives::Address::repeat_byte(0x42);
        let sig = vec![0xabu8; 128];
        let enc = encode_epoch_attestation_sidecar(940, candidate, 0x0002, &sig);
        let (ep, cand, sid, out_sig) = decode_epoch_attestation_sidecar(&enc).expect("valid");
        assert_eq!(ep, 940);
        assert_eq!(cand, candidate);
        assert_eq!(sid, 0x0002);
        assert_eq!(out_sig, sig);
        // Trailing byte rejected
        let mut bad = enc.clone();
        bad.push(0x00);
        assert!(decode_epoch_attestation_sidecar(&bad).is_none());
        // Bad magic rejected
        let mut bad_magic = enc.clone();
        bad_magic[0] ^= 0xff;
        assert!(decode_epoch_attestation_sidecar(&bad_magic).is_none());
        // Zero scheme rejected
        let zero_scheme = encode_epoch_attestation_sidecar(940, candidate, 0, &sig);
        assert!(decode_epoch_attestation_sidecar(&zero_scheme).is_none());
        // Deterministic sidecar commitment
        let c1 =
            compute_epoch_sidecar_commitment(940, B256::repeat_byte(0x11), B256::repeat_byte(0x22));
        let c2 =
            compute_epoch_sidecar_commitment(940, B256::repeat_byte(0x11), B256::repeat_byte(0x22));
        let c3 =
            compute_epoch_sidecar_commitment(941, B256::repeat_byte(0x11), B256::repeat_byte(0x22));
        assert_eq!(c1, c2);
        assert_ne!(c1, c3);
    }
}
