//! PQ equivocation evidence of XDPoS PQ Consensus v0.5: deterministic verification, the
//! penalty record and automated `PQRegistry` (`0x...009b`) candidate key retirement.
//! Built only with the `pq-devnet` feature, and enforced only on a chain whose genesis sets
//! the `pqV05EquivocationPolicy` object ([`PqEquivocationPolicy`]). Every built-in network
//! leaves it disabled, so no block, header or state of mainnet, Apothem or the devnets changes.
//!
//! Evidence follows the proposed rule of `spec/consensus/pq-votes-qc-tc.md` section 7.1:
//! two different signed payloads of the same signer, for the same role (vote or seal), the same
//! round and the same chain. Both signatures are verified as hybrid PQ signatures under the
//! signer's candidate key in `PQRegistry` slot 3; the payloads are compared, never the
//! signature bytes, so two signatures over one payload are not evidence. The chain is bound by
//! `M'`, which carries the chain id and the genesis hash.
//!
//! Evidence reaches execution inside a transaction to `0x...009b` whose calldata starts with
//! [`EVIDENCE_SELECTOR`], so every node sees the same evidence in the same block and in the same
//! order. [`penalty_writes`] plans the `0x...009b` writes.
//!
//! Side-channel note: every input is a public signature, header, storage word or configuration
//! value; no secret key material is handled, so no constant-time requirement applies here.

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rlp::{Decodable, Encodable};
use xone_chainspec::{ChainSpec, PqEquivocationPenalty, PqEquivocationPolicy};
use xone_primitives::{Domain, Header, Vote};

use super::cert::{self, vote_digest, vote_payload, Scheme};
use super::hybrid::{self, HybridScheme};
use super::pq_keys_root::StorageWrite;
use super::pq_registry_a1::{
    mapping_address_slot, mapping_bytes32_slot, read_candidate_record, read_config,
    struct_field_slot, CandidateKey, SLOT_CANDIDATE_RECORD, SLOT_RETIRED_KEY,
};

/// Selector of an evidence submission: the first 4 bytes of
/// `keccak256("submitPqEquivocationEvidence(bytes)")`. `PQRegistry` has no such function, so
/// without the policy the call reaches the contract as today.
pub const EVIDENCE_SELECTOR: [u8; 4] = [0xf3, 0x3d, 0xb6, 0xe2];

/// Largest evidence submission accepted, calldata included.
pub const MAX_EVIDENCE_BYTES: usize = 64 * 1024;

/// Largest number of evidence submissions enforced in one block; later ones are ignored.
pub const MAX_EVIDENCE_PER_BLOCK: usize = 64;

/// Devnet penalty map of the `exclude` mode: `mapping(address => bool)` in `0x...009b`.
/// Slot 10 is outside the contract's slots `0..=9`, and the contract never writes it.
pub const SLOT_PQ_EQUIVOCATION_PENALTY: u64 = 10;

/// Role byte of vote evidence.
pub const ROLE_VOTE: u8 = 0;
/// Role byte of seal (proposal) evidence.
pub const ROLE_SEAL: u8 = 1;

/// Two signed items offered as PQ equivocation evidence, in canonical order (the item with
/// the smaller encoding first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqEquivocationEvidence {
    /// Two votes.
    Votes(Box<(Vote, Vote)>),
    /// Two sealed V2 headers, RLP-encoded.
    Seals(Box<(Bytes, Bytes)>),
}

/// A verified offence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedEquivocation {
    /// The validator that signed both items.
    pub signer: Address,
    /// The round both items are for.
    pub round: u64,
    /// The epoch gap of the votes; for seals, the epoch both headers are in.
    pub gap: u64,
}

/// Why evidence is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceError {
    #[error("the evidence submission is malformed")]
    Malformed,
    #[error("the evidence submission is too large")]
    TooLarge,
    #[error("role {0} is not vote (0) or seal (1)")]
    UnknownRole(u8),
    #[error("the two items are the same")]
    Identical,
    #[error("the two items sign the same payload")]
    SamePayload,
    #[error("the two items are for different rounds")]
    RoundMismatch,
    #[error("the two votes are for different epoch gaps")]
    GapMismatch,
    #[error("the two headers are in different epochs")]
    EpochMismatch,
    #[error("a signature is not a valid hybrid PQ signature of a registered candidate key")]
    BadSignature,
    #[error("the two items have different signers")]
    SignerMismatch,
    #[error("the chain spec does not enable the hybrid PQ scheme")]
    PqOff,
}

fn encode_items(role: u8, a: Bytes, b: Bytes) -> Vec<u8> {
    let mut body = Vec::new();
    role.encode(&mut body);
    a.encode(&mut body);
    b.encode(&mut body);
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: body.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(&body);
    out
}

impl PqEquivocationEvidence {
    /// Vote evidence from a pair of votes, such as the pair the BFT driver reports, in
    /// canonical order.
    #[must_use]
    pub fn from_votes(first: Vote, second: Vote) -> Self {
        let (e1, e2) = (alloy_rlp::encode(&first), alloy_rlp::encode(&second));
        if e2 < e1 {
            Self::Votes(Box::new((second, first)))
        } else {
            Self::Votes(Box::new((first, second)))
        }
    }

    /// Seal evidence from two headers, in canonical order.
    #[must_use]
    pub fn from_seals(first: &Header, second: &Header) -> Self {
        let e1: Bytes = alloy_rlp::encode(first).into();
        let e2: Bytes = alloy_rlp::encode(second).into();
        if e2 < e1 {
            Self::Seals(Box::new((e2, e1)))
        } else {
            Self::Seals(Box::new((e1, e2)))
        }
    }

    /// RLP payload: `[role, item1, item2]`, each item a byte string.
    #[must_use]
    pub fn encode_payload(&self) -> Vec<u8> {
        match self {
            Self::Votes(v) => encode_items(
                ROLE_VOTE,
                alloy_rlp::encode(&v.0).into(),
                alloy_rlp::encode(&v.1).into(),
            ),
            Self::Seals(h) => encode_items(ROLE_SEAL, h.0.clone(), h.1.clone()),
        }
    }

    /// Calldata of the submission transaction: [`EVIDENCE_SELECTOR`] then [`Self::encode_payload`].
    #[must_use]
    pub fn calldata(&self) -> Vec<u8> {
        let mut out = EVIDENCE_SELECTOR.to_vec();
        out.extend_from_slice(&self.encode_payload());
        out
    }

    /// Decode a submission's calldata. `None` when it does not carry [`EVIDENCE_SELECTOR`];
    /// otherwise the decoded evidence or the reason it is malformed. The two items must be in
    /// canonical order, so one offence has exactly one encoding.
    pub fn from_calldata(data: &[u8]) -> Option<Result<Self, EvidenceError>> {
        let payload = data.strip_prefix(&EVIDENCE_SELECTOR[..])?;
        Some(Self::decode_payload(payload))
    }

    fn decode_payload(payload: &[u8]) -> Result<Self, EvidenceError> {
        if payload.len() > MAX_EVIDENCE_BYTES {
            return Err(EvidenceError::TooLarge);
        }
        let mut buf = payload;
        let list = alloy_rlp::Header::decode(&mut buf).map_err(|_| EvidenceError::Malformed)?;
        if !list.list || list.payload_length != buf.len() {
            return Err(EvidenceError::Malformed);
        }
        let role = u8::decode(&mut buf).map_err(|_| EvidenceError::Malformed)?;
        let first = Bytes::decode(&mut buf).map_err(|_| EvidenceError::Malformed)?;
        let second = Bytes::decode(&mut buf).map_err(|_| EvidenceError::Malformed)?;
        if !buf.is_empty() {
            return Err(EvidenceError::Malformed);
        }
        if second < first {
            return Err(EvidenceError::Malformed);
        }
        match role {
            ROLE_VOTE => {
                let a = decode_exact_vote(&first)?;
                let b = decode_exact_vote(&second)?;
                Ok(Self::Votes(Box::new((a, b))))
            }
            ROLE_SEAL => Ok(Self::Seals(Box::new((first, second)))),
            other => Err(EvidenceError::UnknownRole(other)),
        }
    }
}

fn decode_exact_vote(b: &[u8]) -> Result<Vote, EvidenceError> {
    let mut buf = b;
    let v = Vote::decode(&mut buf).map_err(|_| EvidenceError::Malformed)?;
    if !buf.is_empty() || alloy_rlp::encode(&v) != b {
        return Err(EvidenceError::Malformed);
    }
    Ok(v)
}

/// The address the ECDSA half of a hybrid signature recovers to, without the PQ check. Used
/// only to find the candidate record whose key the PQ half must match.
fn classical_signer(
    spec: &ChainSpec,
    domain: Domain,
    payload: &[u8],
    sig: &[u8],
) -> Result<Address, EvidenceError> {
    if sig.len() <= xone_primitives::CLASSICAL_SIG {
        return Err(EvidenceError::BadSignature);
    }
    let ec = &sig[..xone_primitives::CLASSICAL_SIG];
    let msg = if sig.len() == hybrid::BACKUP_SIG {
        xone_evm::fees::hybrid_message_for(
            spec,
            domain,
            xone_primitives::pq_registry::BACKUP_ALG,
            payload,
        )
    } else {
        hybrid::message(domain, spec, payload)
    };
    cert::Secp
        .recover(&keccak256(&msg), ec)
        .map_err(|_| EvidenceError::BadSignature)
}

/// Keys that may have signed for `signer`: its active and pending candidate keys in slot 3,
/// even when the record is retired, so evidence against an already retired key still verifies
/// and a second submission is a no-op rather than an error.
fn signer_keys(signer: Address, sload: &impl Fn(B256) -> U256) -> Vec<CandidateKey> {
    let rec = read_candidate_record(signer, sload);
    rec.active.into_iter().chain(rec.pending).collect()
}

/// Recover the signer of one hybrid PQ signature over `payload` in `domain`, trying each
/// candidate key of `claimed`. A 65-byte classical signature never counts.
fn recover_hybrid(
    spec: &ChainSpec,
    domain: Domain,
    payload: &[u8],
    digest: &B256,
    sig: &[u8],
    gap: Option<u64>,
    keys: &[CandidateKey],
) -> Result<Address, EvidenceError> {
    if !spec.pq_devnet() {
        return Err(EvidenceError::PqOff);
    }
    let claimed = classical_signer(spec, domain, payload, sig)?;
    if sig.len() <= xone_primitives::CLASSICAL_SIG {
        return Err(EvidenceError::BadSignature);
    }
    for k in keys {
        let mut map = BTreeMap::new();
        map.insert(claimed, k.public_key.clone());
        let Some(mut scheme) = HybridScheme::new(spec, &map, domain, payload) else {
            return Err(EvidenceError::PqOff);
        };
        if domain != Domain::SealV2 {
            if let Some(g) = gap {
                scheme = scheme.with_epoch(g);
            }
        }
        if let Ok(who) = scheme.recover(digest, sig) {
            if who == claimed {
                return Ok(who);
            }
        }
    }
    Err(EvidenceError::BadSignature)
}

/// Stage 4 (pure PQ) vote signer: the registered candidate whose active or pending key in
/// slot 3 verifies the PQ part of `sig`, among `candidates` (the 0x88 candidate list). The
/// vote may carry the PQ signature alone or a hybrid-length signature with any first 65
/// bytes, as Stage 4 consensus accepts both. None or more than one match is
/// a refusal. A backup-family signature is never matched here.
#[allow(clippy::too_many_arguments)]
fn stage4_vote_signer(
    spec: &ChainSpec,
    payload: &[u8],
    sig: &[u8],
    candidates: &[Address],
    sload: &impl Fn(B256) -> U256,
) -> Result<Address, EvidenceError> {
    let (Some(id), Some(hybrid_len)) = (hybrid::pq_id(spec), hybrid::hybrid_sig(spec)) else {
        return Err(EvidenceError::BadSignature);
    };
    let pq = if sig.len() == hybrid_len {
        &sig[xone_primitives::CLASSICAL_SIG..]
    } else if sig.len() + xone_primitives::CLASSICAL_SIG == hybrid_len {
        sig
    } else {
        return Err(EvidenceError::BadSignature);
    };
    let msg = hybrid::message(Domain::VoteV2, spec, payload);
    let mut found = None;
    for &who in candidates {
        let ok = signer_keys(who, sload)
            .iter()
            .any(|k| xone_evm::precompiles::pq_devnet_verify(id, &k.public_key, &msg, pq));
        if ok {
            if found.is_some_and(|f| f != who) {
                return Err(EvidenceError::BadSignature);
            }
            found = Some(who);
        }
    }
    found.ok_or(EvidenceError::BadSignature)
}

/// Verify vote evidence. `sload` reads `0x...009b` storage at the state the evidence is
/// enforced on.
pub fn verify_votes(
    spec: &ChainSpec,
    a: &Vote,
    b: &Vote,
    sload: impl Fn(B256) -> U256,
    candidates: &[Address],
) -> Result<VerifiedEquivocation, EvidenceError> {
    if a == b {
        return Err(EvidenceError::Identical);
    }
    let (ia, ib) = (&a.proposed_block_info, &b.proposed_block_info);
    if ia.round != ib.round {
        return Err(EvidenceError::RoundMismatch);
    }
    if a.gap_number != b.gap_number {
        return Err(EvidenceError::GapMismatch);
    }
    if ia == ib {
        return Err(EvidenceError::SamePayload);
    }
    if !spec.pq_devnet() {
        return Err(EvidenceError::PqOff);
    }
    let pa = vote_payload(ia, a.gap_number);
    let pb = vote_payload(ib, b.gap_number);
    if spec.is_pq_v05_pure_pq_gap(a.gap_number) {
        let sa = stage4_vote_signer(spec, &pa, &a.signature, candidates, &sload)?;
        let sb = stage4_vote_signer(spec, &pb, &b.signature, candidates, &sload)?;
        if sa != sb {
            return Err(EvidenceError::SignerMismatch);
        }
        return Ok(VerifiedEquivocation {
            signer: sa,
            round: ia.round,
            gap: a.gap_number,
        });
    }
    let claimed = classical_signer(spec, Domain::VoteV2, &pa, &a.signature)?;
    let keys = signer_keys(claimed, &sload);
    if keys.is_empty() {
        return Err(EvidenceError::BadSignature);
    }
    let sa = recover_hybrid(
        spec,
        Domain::VoteV2,
        &pa,
        &vote_digest(ia, a.gap_number),
        &a.signature,
        Some(a.gap_number),
        &keys,
    )?;
    let sb = recover_hybrid(
        spec,
        Domain::VoteV2,
        &pb,
        &vote_digest(ib, b.gap_number),
        &b.signature,
        Some(b.gap_number),
        &keys,
    )?;
    if sa != sb {
        return Err(EvidenceError::SignerMismatch);
    }
    Ok(VerifiedEquivocation {
        signer: sa,
        round: ia.round,
        gap: a.gap_number,
    })
}

/// Verify seal evidence: two V2 headers of one round and one epoch, with different seal
/// hashes, both sealed with a valid hybrid PQ seal of the same registered candidate.
pub fn verify_seals(
    spec: &ChainSpec,
    a: &[u8],
    b: &[u8],
    sload: impl Fn(B256) -> U256,
) -> Result<VerifiedEquivocation, EvidenceError> {
    if a == b {
        return Err(EvidenceError::Identical);
    }
    if !spec.pq_devnet() {
        return Err(EvidenceError::PqOff);
    }
    let subnet = spec.xdpos.subnet;
    let ha = Header::decode_spec(&mut &a[..], subnet).map_err(|_| EvidenceError::Malformed)?;
    let hb = Header::decode_spec(&mut &b[..], subnet).map_err(|_| EvidenceError::Malformed)?;
    let ra = ha
        .extra_fields_v2()
        .map_err(|_| EvidenceError::Malformed)?
        .round;
    let rb = hb
        .extra_fields_v2()
        .map_err(|_| EvidenceError::Malformed)?
        .round;
    if ra != rb {
        return Err(EvidenceError::RoundMismatch);
    }
    let epoch_len = spec.xdpos.epoch.max(1);
    let (ea, eb) = (ha.number / epoch_len, hb.number / epoch_len);
    if ea != eb {
        return Err(EvidenceError::EpochMismatch);
    }
    let (sa, sb) = (spec.v2_sig_hash(&ha), spec.v2_sig_hash(&hb));
    if sa == sb {
        return Err(EvidenceError::SamePayload);
    }
    let claimed = classical_signer(spec, Domain::SealV2, sa.as_slice(), &ha.validator)?;
    let keys = signer_keys(claimed, &sload);
    if keys.is_empty() {
        return Err(EvidenceError::BadSignature);
    }
    let wa = recover_hybrid(
        spec,
        Domain::SealV2,
        sa.as_slice(),
        &sa,
        &ha.validator,
        None,
        &keys,
    )?;
    let wb = recover_hybrid(
        spec,
        Domain::SealV2,
        sb.as_slice(),
        &sb,
        &hb.validator,
        None,
        &keys,
    )?;
    if wa != wb {
        return Err(EvidenceError::SignerMismatch);
    }
    Ok(VerifiedEquivocation {
        signer: wa,
        round: ra,
        gap: ea,
    })
}

/// Verify decoded evidence.
/// `candidates` is the 0x88 candidate list, used to find the signer of Stage 4 votes.
pub fn verify(
    spec: &ChainSpec,
    evidence: &PqEquivocationEvidence,
    sload: impl Fn(B256) -> U256,
    candidates: &[Address],
) -> Result<VerifiedEquivocation, EvidenceError> {
    match evidence {
        PqEquivocationEvidence::Votes(v) => verify_votes(spec, &v.0, &v.1, sload, candidates),
        PqEquivocationEvidence::Seals(h) => verify_seals(spec, &h.0, &h.1, sload),
    }
}

/// Slot of the `exclude`-mode penalty flag of `offender`.
#[must_use]
pub fn penalty_slot(offender: Address) -> B256 {
    mapping_address_slot(offender, SLOT_PQ_EQUIVOCATION_PENALTY)
}

/// Whether `who` is recorded in the penalty map.
pub fn is_penalised(who: Address, sload: impl Fn(B256) -> U256) -> bool {
    !sload(penalty_slot(who)).is_zero()
}

/// The `0x...009b` writes for one verified offence at block `number`, in a fixed order:
/// the penalty flag (mode `exclude`), then the key retirement ([`retire_writes`]). Empty when
/// the policy is not active at `number`.
pub fn penalty_writes(
    policy: &PqEquivocationPolicy,
    spec: &ChainSpec,
    number: u64,
    offence: &VerifiedEquivocation,
    sload: impl Fn(B256) -> U256,
) -> Vec<StorageWrite> {
    if !policy.active_at(spec, number) {
        return Vec::new();
    }
    let mut out = Vec::new();
    if policy.penalty == PqEquivocationPenalty::Exclude && !is_penalised(offence.signer, &sload) {
        out.push(StorageWrite {
            slot: penalty_slot(offence.signer),
            value: U256::from(1u64),
        });
    }
    if policy.retire_key {
        out.extend(retire_writes(offence.signer, number, &sload));
    }
    out
}

/// Retire the candidate PQ key of `candidate` as `PQRegistry.revokeCandidatePQ` does:
/// a due pending rotation is activated first (the superseded active key goes to `retiredKeys`,
/// slot 6), then bit 80 of the active header is set, the active key hash and any pending key
/// hash go to slot 6, and the pending entry is cleared. Empty when the candidate is not
/// registered or already retired.
pub fn retire_writes(
    candidate: Address,
    number: u64,
    sload: impl Fn(B256) -> U256,
) -> Vec<StorageWrite> {
    let base = mapping_address_slot(candidate, SLOT_CANDIDATE_RECORD);
    let hash_slot = struct_field_slot(base, 1);
    let pend_hdr_slot = struct_field_slot(base, 2);
    let pend_hash_slot = struct_field_slot(base, 3);
    let active_pk_slot = struct_field_slot(base, 4);
    let pend_pk_slot = struct_field_slot(base, 5);
    let mut hdr = sload(base);
    let mut active_hash = B256::from(sload(hash_slot));
    if active_hash.is_zero() || ((hdr >> 80) & U256::from(1u64)) != U256::ZERO {
        return Vec::new();
    }
    let cfg = read_config(&sload);
    let epoch = number / cfg.epoch_len.max(1);
    let stored_pending = B256::from(sload(pend_hash_slot));
    let pend_hdr = sload(pend_hdr_slot);
    let retired_slot = |h: B256| mapping_bytes32_slot(h, SLOT_RETIRED_KEY);
    let mut out = Vec::new();
    let mut pending = stored_pending;
    let mut activated = false;
    if !stored_pending.is_zero() && pending_activation_epoch(pend_hdr) <= epoch {
        // _activatePending: the superseded active key is retired, the pending key becomes active
        out.push(StorageWrite {
            slot: retired_slot(active_hash),
            value: U256::from(1u64),
        });
        hdr = pend_hdr;
        active_hash = stored_pending;
        out.push(StorageWrite {
            slot: hash_slot,
            value: U256::from_be_bytes(active_hash.0),
        });
        out.extend(move_bytes(pend_pk_slot, active_pk_slot, &sload));
        pending = B256::ZERO;
        activated = true;
    }
    out.push(StorageWrite {
        slot: base,
        value: hdr | (U256::from(1u64) << 80),
    });
    out.push(StorageWrite {
        slot: retired_slot(active_hash),
        value: U256::from(1u64),
    });
    if !pending.is_zero() || activated {
        if !pending.is_zero() {
            out.push(StorageWrite {
                slot: retired_slot(pending),
                value: U256::from(1u64),
            });
        }
        out.push(StorageWrite {
            slot: pend_hdr_slot,
            value: U256::ZERO,
        });
        out.push(StorageWrite {
            slot: pend_hash_slot,
            value: U256::ZERO,
        });
        out.push(StorageWrite {
            slot: pend_pk_slot,
            value: U256::ZERO,
        });
    }
    out
}

fn pending_activation_epoch(hdr: U256) -> u64 {
    let b = (hdr >> 16u32).to_be_bytes::<32>();
    u64::from_be_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]])
}

/// Writes that copy the Solidity `bytes` stored at `from` to `to`. A long value keeps its data
/// under `keccak256(slot)`, so the data words move with the head word.
fn move_bytes(from: B256, to: B256, sload: &impl Fn(B256) -> U256) -> Vec<StorageWrite> {
    let head = sload(from);
    let mut out = vec![StorageWrite {
        slot: to,
        value: head,
    }];
    if (head & U256::from(1u64)) == U256::from(1u64) {
        let len = usize::try_from(head >> 1).unwrap_or(0).min(24 * 1024);
        let from_base = keccak256(from.as_slice());
        let to_base = keccak256(to.as_slice());
        for i in 0..len.div_ceil(32) {
            let i = u64::try_from(i).unwrap_or(u64::MAX);
            out.push(StorageWrite {
                slot: struct_field_slot(to_base, i),
                value: sload(struct_field_slot(from_base, i)),
            });
        }
    }
    out
}

/// The penalty list of an epoch switch with the recorded `exclude`-mode offenders of `pool`
/// added, sorted. Returns `penalties` unchanged when the policy is not active at `number` or
/// its mode is not `exclude`.
#[must_use]
pub fn with_recorded_penalties(
    policy: &PqEquivocationPolicy,
    spec: &ChainSpec,
    number: u64,
    pool: &[Address],
    mut penalties: Vec<Address>,
    sload: impl Fn(B256) -> U256,
) -> Vec<Address> {
    if !policy.active_at(spec, number) || policy.penalty != PqEquivocationPenalty::Exclude {
        return penalties;
    }
    for c in pool {
        if is_penalised(*c, &sload) && !penalties.contains(c) {
            penalties.push(*c);
        }
    }
    penalties.sort_unstable();
    penalties
}
