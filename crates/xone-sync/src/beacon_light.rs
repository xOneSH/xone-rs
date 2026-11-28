//! Beacon light client (#2087), behind the `beacon-light` feature and not wired into sync yet.
//! Slice 1: the header and sync-aggregate types and the sync-committee signature check.
//! Slice 2: `LightClientBootstrap` and `LightClientFinalityUpdate` from the beacon API, checked
//! against a trusted root and their Merkle branches (Electra/Fulu generalized indices), and the
//! execution block each finalized header carries.
//! Slice 3: `LightClientUpdate` (the next sync committee) and [`Store`], which follows the
//! finalized header across sync-committee periods. The head feed into sync comes later.

use blst::min_pk::{AggregatePublicKey, PublicKey, Signature};
use blst::BLST_ERROR;
use sha2::{Digest, Sha256};

/// Size of the sync committee on mainnet-preset chains.
pub const SYNC_COMMITTEE_SIZE: usize = 512;
/// `DOMAIN_SYNC_COMMITTEE`.
const DOMAIN_SYNC_COMMITTEE: [u8; 4] = [7, 0, 0, 0];
/// The Ethereum BLS signature ciphersuite (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`). Slice 1
/// had `SSZ` for `SSWU`; its synthetic test signed with the same tag, so only real data shows it.
const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// `BeaconBlockHeader`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BeaconHeader {
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: [u8; 32],
    pub state_root: [u8; 32],
    pub body_root: [u8; 32],
}

/// `SyncAggregate`: who signed (one bit per committee member) and the aggregate signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncAggregate {
    pub bits: [u8; SYNC_COMMITTEE_SIZE / 8],
    pub signature: [u8; 96],
}

/// Why a sync aggregate is refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LightError {
    #[error("committee has {0} keys, need {SYNC_COMMITTEE_SIZE}")]
    CommitteeSize(usize),
    #[error("{0} participants, need at least {1}")]
    TooFewParticipants(usize, usize),
    #[error("bad public key or signature encoding")]
    Encoding,
    #[error("signature does not verify")]
    BadSignature,
}

fn sha(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

fn u64_chunk(v: u64) -> [u8; 32] {
    let mut c = [0u8; 32];
    c[..8].copy_from_slice(&v.to_le_bytes());
    c
}

impl BeaconHeader {
    /// SSZ `hash_tree_root`: five 32-byte leaves padded to eight.
    pub fn hash_tree_root(&self) -> [u8; 32] {
        let l = [
            u64_chunk(self.slot),
            u64_chunk(self.proposer_index),
            self.parent_root,
            self.state_root,
            self.body_root,
            [0; 32],
            [0; 32],
            [0; 32],
        ];
        let a: Vec<[u8; 32]> = l.chunks(2).map(|p| sha(&p[0], &p[1])).collect();
        let b = [sha(&a[0], &a[1]), sha(&a[2], &a[3])];
        sha(&b[0], &b[1])
    }
}

/// `compute_domain(DOMAIN_SYNC_COMMITTEE, fork_version, genesis_validators_root)`.
pub fn sync_domain(fork_version: [u8; 4], genesis_validators_root: [u8; 32]) -> [u8; 32] {
    let mut fv = [0u8; 32];
    fv[..4].copy_from_slice(&fork_version);
    let fork_data_root = sha(&fv, &genesis_validators_root);
    let mut d = [0u8; 32];
    d[..4].copy_from_slice(&DOMAIN_SYNC_COMMITTEE);
    d[4..].copy_from_slice(&fork_data_root[..28]);
    d
}

/// Check that at least `min_participants` committee members signed `header` and that their
/// aggregate signature is valid. `fork_version` is the one in force at the slot before the
/// signature slot. Returns the participant count.
pub fn verify_sync_aggregate(
    header: &BeaconHeader,
    agg: &SyncAggregate,
    committee: &[[u8; 48]],
    fork_version: [u8; 4],
    genesis_validators_root: [u8; 32],
    min_participants: usize,
) -> Result<usize, LightError> {
    if committee.len() != SYNC_COMMITTEE_SIZE {
        return Err(LightError::CommitteeSize(committee.len()));
    }
    let n: usize = agg
        .bits
        .iter()
        .map(|b| b.count_ones())
        .sum::<u32>()
        .try_into()
        .unwrap_or(usize::MAX);
    if n < min_participants.max(1) {
        return Err(LightError::TooFewParticipants(n, min_participants.max(1)));
    }
    let mut keys = Vec::with_capacity(n);
    for (i, pk) in committee.iter().enumerate() {
        if (agg.bits[i / 8] >> (i % 8)) & 1 == 1 {
            keys.push(PublicKey::from_bytes(pk).map_err(|_| LightError::Encoding)?);
        }
    }
    let refs: Vec<&PublicKey> = keys.iter().collect();
    let _ = AggregatePublicKey::aggregate(&refs, false).map_err(|_| LightError::Encoding)?;
    let sig = Signature::from_bytes(&agg.signature).map_err(|_| LightError::Encoding)?;
    let msg = sha(
        &header.hash_tree_root(),
        &sync_domain(fork_version, genesis_validators_root),
    );
    match sig.fast_aggregate_verify(true, &msg, DST, &refs) {
        BLST_ERROR::BLST_SUCCESS => Ok(n),
        _ => Err(LightError::BadSignature),
    }
}

fn merkleize(mut layer: Vec<[u8; 32]>) -> [u8; 32] {
    let width = layer.len().next_power_of_two().max(1);
    layer.resize(width, [0; 32]);
    while layer.len() > 1 {
        layer = layer.chunks(2).map(|p| sha(&p[0], &p[1])).collect();
    }
    layer[0]
}

fn bytes_root(b: &[u8]) -> [u8; 32] {
    merkleize(
        b.chunks(32)
            .map(|c| {
                let mut x = [0u8; 32];
                x[..c.len()].copy_from_slice(c);
                x
            })
            .collect(),
    )
}

/// `is_valid_merkle_branch`: `leaf` at `index` of a tree of `branch.len()` levels has `root`.
pub fn valid_branch(leaf: [u8; 32], branch: &[[u8; 32]], index: u64, root: [u8; 32]) -> bool {
    let mut v = leaf;
    for (i, b) in branch.iter().enumerate() {
        v = if (index >> i) & 1 == 1 {
            sha(b, &v)
        } else {
            sha(&v, b)
        };
    }
    v == root
}

/// Generalized indices of Electra and Fulu (`CURRENT_SYNC_COMMITTEE_GINDEX_ELECTRA` 86,
/// `FINALIZED_ROOT_GINDEX_ELECTRA` 169, `EXECUTION_PAYLOAD_GINDEX` 25) as (depth, index).
const CURRENT_SYNC_COMMITTEE: (usize, u64) = (6, 86 - 64);
const FINALIZED_ROOT: (usize, u64) = (7, 169 - 128);
const EXECUTION_PAYLOAD: (usize, u64) = (4, 25 - 16);
/// `NEXT_SYNC_COMMITTEE_GINDEX_ELECTRA` 87.
const NEXT_SYNC_COMMITTEE: (usize, u64) = (6, 87 - 64);
/// `EPOCHS_PER_SYNC_COMMITTEE_PERIOD * SLOTS_PER_EPOCH` on mainnet-preset chains.
pub const SLOTS_PER_PERIOD: u64 = 8192;

/// `SyncCommittee`: 512 public keys and their aggregate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncCommittee {
    pub pubkeys: Vec<[u8; 48]>,
    pub aggregate_pubkey: [u8; 48],
}

impl SyncCommittee {
    pub fn hash_tree_root(&self) -> [u8; 32] {
        let keys = merkleize(self.pubkeys.iter().map(|k| bytes_root(k)).collect());
        sha(&keys, &bytes_root(&self.aggregate_pubkey))
    }
}

/// The Deneb-to-Fulu `ExecutionPayloadHeader`, kept as its field roots plus the block it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionHeader {
    pub block_number: u64,
    pub block_hash: [u8; 32],
    roots: Vec<[u8; 32]>,
}

impl ExecutionHeader {
    pub fn hash_tree_root(&self) -> [u8; 32] {
        merkleize(self.roots.clone())
    }
}

/// `LightClientHeader`: the beacon header, its execution payload header and the branch that ties
/// the two together through `body_root`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LightHeader {
    pub beacon: BeaconHeader,
    pub execution: ExecutionHeader,
    pub execution_branch: Vec<[u8; 32]>,
}

impl LightHeader {
    /// `is_valid_light_client_header`.
    pub fn valid(&self) -> bool {
        self.execution_branch.len() == EXECUTION_PAYLOAD.0
            && valid_branch(
                self.execution.hash_tree_root(),
                &self.execution_branch,
                EXECUTION_PAYLOAD.1,
                self.beacon.body_root,
            )
    }
}

/// Why a bootstrap or an update is refused, beyond [`LightError`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum UpdateError {
    #[error("malformed beacon API JSON: {0}")]
    Json(&'static str),
    #[error("header root is not the trusted root")]
    WrongRoot,
    #[error("execution branch does not match the beacon body root")]
    BadExecutionBranch,
    #[error("{0} branch does not match the state root")]
    BadBranch(&'static str),
    #[error("signature slot {sig} is not after the attested slot {attested}")]
    SlotOrder { sig: u64, attested: u64 },
    #[error(transparent)]
    Light(#[from] LightError),
}

/// `LightClientBootstrap` checked against the trusted checkpoint root: returns its header and the
/// current sync committee.
pub fn verify_bootstrap(
    trusted_root: [u8; 32],
    data: &serde_json::Value,
) -> Result<(LightHeader, SyncCommittee), UpdateError> {
    let header = json::light_header(&data["header"])?;
    if header.beacon.hash_tree_root() != trusted_root {
        return Err(UpdateError::WrongRoot);
    }
    if !header.valid() {
        return Err(UpdateError::BadExecutionBranch);
    }
    let committee = json::committee(&data["current_sync_committee"])?;
    let branch = json::roots(&data["current_sync_committee_branch"])?;
    if branch.len() != CURRENT_SYNC_COMMITTEE.0
        || !valid_branch(
            committee.hash_tree_root(),
            &branch,
            CURRENT_SYNC_COMMITTEE.1,
            header.beacon.state_root,
        )
    {
        return Err(UpdateError::BadBranch("current sync committee"));
    }
    Ok((header, committee))
}

/// `LightClientFinalityUpdate` checked against the sync committee of its signature period:
/// the attested header is signed by at least `min_participants` members, it commits to the
/// finalized header, and both headers carry a valid execution header. Returns the finalized
/// header. `fork_version` is the one in force at `signature_slot - 1`.
pub fn verify_finality_update(
    committee: &SyncCommittee,
    data: &serde_json::Value,
    fork_version: [u8; 4],
    genesis_validators_root: [u8; 32],
    min_participants: usize,
) -> Result<LightHeader, UpdateError> {
    let attested = json::light_header(&data["attested_header"])?;
    let finalized = json::light_header(&data["finalized_header"])?;
    let sig_slot = json::u64_of(&data["signature_slot"])?;
    if sig_slot <= attested.beacon.slot {
        return Err(UpdateError::SlotOrder {
            sig: sig_slot,
            attested: attested.beacon.slot,
        });
    }
    if !attested.valid() || !finalized.valid() {
        return Err(UpdateError::BadExecutionBranch);
    }
    let branch = json::roots(&data["finality_branch"])?;
    if branch.len() != FINALIZED_ROOT.0
        || !valid_branch(
            finalized.beacon.hash_tree_root(),
            &branch,
            FINALIZED_ROOT.1,
            attested.beacon.state_root,
        )
    {
        return Err(UpdateError::BadBranch("finality"));
    }
    let agg = json::aggregate(&data["sync_aggregate"])?;
    verify_sync_aggregate(
        &attested.beacon,
        &agg,
        &committee.pubkeys,
        fork_version,
        genesis_validators_root,
        min_participants,
    )?;
    Ok(finalized)
}

/// `LightClientOptimisticUpdate` checked against the sync committee of its signature period:
/// the attested header is signed by at least `min_participants` members and carries a valid
/// execution header. Returns the attested header (#2554).
pub fn verify_optimistic_update(
    committee: &SyncCommittee,
    data: &serde_json::Value,
    fork_version: [u8; 4],
    genesis_validators_root: [u8; 32],
    min_participants: usize,
) -> Result<LightHeader, UpdateError> {
    let attested = json::light_header(&data["attested_header"])?;
    let sig_slot = json::u64_of(&data["signature_slot"])?;
    if sig_slot <= attested.beacon.slot {
        return Err(UpdateError::SlotOrder {
            sig: sig_slot,
            attested: attested.beacon.slot,
        });
    }
    if !attested.valid() {
        return Err(UpdateError::BadExecutionBranch);
    }
    let agg = json::aggregate(&data["sync_aggregate"])?;
    verify_sync_aggregate(
        &attested.beacon,
        &agg,
        &committee.pubkeys,
        fork_version,
        genesis_validators_root,
        min_participants,
    )?;
    Ok(attested)
}

/// The next sync committee a `LightClientUpdate` carries, checked against the attested state
/// root only (no signature): the link a client uses to cross into the next period.
pub fn next_committee(
    data: &serde_json::Value,
) -> Result<(LightHeader, SyncCommittee), UpdateError> {
    let attested = json::light_header(&data["attested_header"])?;
    if !attested.valid() {
        return Err(UpdateError::BadExecutionBranch);
    }
    let next = json::committee(&data["next_sync_committee"])?;
    let branch = json::roots(&data["next_sync_committee_branch"])?;
    if branch.len() != NEXT_SYNC_COMMITTEE.0
        || !valid_branch(
            next.hash_tree_root(),
            &branch,
            NEXT_SYNC_COMMITTEE.1,
            attested.beacon.state_root,
        )
    {
        return Err(UpdateError::BadBranch("next sync committee"));
    }
    Ok((attested, next))
}

/// Why the store does not take an update.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StoreError {
    #[error("signature period {sig} is neither the store period {store} nor the next one with a known committee")]
    Period { sig: u64, store: u64 },
    #[error(transparent)]
    Update(#[from] UpdateError),
}

/// A light-client store: the latest finalized header and the committees of its period and,
/// once an update names it, the next period, and the signed optimistic head (consensus-specs
/// `LightClientStore`, without the best-valid-update fallback).
#[derive(Clone, Debug)]
pub struct Store {
    pub finalized: LightHeader,
    /// The newest signed head above `finalized` (#2554); it never moves `finalized`.
    pub optimistic: Option<LightHeader>,
    current: SyncCommittee,
    next: Option<SyncCommittee>,
}

impl Store {
    /// From a bootstrap verified with [`verify_bootstrap`].
    pub fn new(finalized: LightHeader, current: SyncCommittee) -> Self {
        Self {
            finalized,
            optimistic: None,
            current,
            next: None,
        }
    }

    pub fn period(&self) -> u64 {
        self.finalized.beacon.slot / SLOTS_PER_PERIOD
    }

    pub fn next_committee(&self) -> Option<&SyncCommittee> {
        self.next.as_ref()
    }

    fn signer(&self, sig_slot: u64) -> Result<&SyncCommittee, StoreError> {
        let (sig, store) = (sig_slot / SLOTS_PER_PERIOD, self.period());
        match (sig == store, sig == store + 1, &self.next) {
            (true, _, _) => Ok(&self.current),
            (_, true, Some(n)) => Ok(n),
            _ => Err(StoreError::Period { sig, store }),
        }
    }

    /// Takes a `LightClientUpdate`: learns the next committee of the store period, and moves the
    /// finalized header forward (rotating the committees when it enters the next period).
    pub fn apply_update(
        &mut self,
        data: &serde_json::Value,
        fork_version: [u8; 4],
        genesis_validators_root: [u8; 32],
        min_participants: usize,
    ) -> Result<(), StoreError> {
        let sig_slot = json::u64_of(&data["signature_slot"])?;
        let (attested, next) = next_committee(data)?;
        let committee = self.signer(sig_slot)?.clone();
        if sig_slot <= attested.beacon.slot {
            return Err(UpdateError::SlotOrder {
                sig: sig_slot,
                attested: attested.beacon.slot,
            }
            .into());
        }
        let agg = json::aggregate(&data["sync_aggregate"])?;
        verify_sync_aggregate(
            &attested.beacon,
            &agg,
            &committee.pubkeys,
            fork_version,
            genesis_validators_root,
            min_participants,
        )
        .map_err(UpdateError::from)?;
        if attested.beacon.slot / SLOTS_PER_PERIOD == self.period() {
            self.next = Some(next);
        }
        Ok(())
    }

    /// Takes a `LightClientOptimisticUpdate` signed by the committee of its period. `Ok(true)`
    /// when the head moved; a header not newer than the finalized one or the current head is
    /// ignored (`Ok(false)`).
    pub fn apply_optimistic_update(
        &mut self,
        data: &serde_json::Value,
        fork_version: [u8; 4],
        genesis_validators_root: [u8; 32],
        min_participants: usize,
    ) -> Result<bool, StoreError> {
        let sig_slot = json::u64_of(&data["signature_slot"])?;
        let committee = self.signer(sig_slot)?.clone();
        let head = verify_optimistic_update(
            &committee,
            data,
            fork_version,
            genesis_validators_root,
            min_participants,
        )?;
        let newest = self
            .optimistic
            .as_ref()
            .map_or(self.finalized.beacon.slot, |o| o.beacon.slot)
            .max(self.finalized.beacon.slot);
        if head.beacon.slot <= newest {
            return Ok(false);
        }
        self.optimistic = Some(head);
        Ok(true)
    }

    /// Takes a `LightClientFinalityUpdate` signed by the committee of its period.
    pub fn apply_finality_update(
        &mut self,
        data: &serde_json::Value,
        fork_version: [u8; 4],
        genesis_validators_root: [u8; 32],
        min_participants: usize,
    ) -> Result<(), StoreError> {
        let sig_slot = json::u64_of(&data["signature_slot"])?;
        let committee = self.signer(sig_slot)?.clone();
        let fin = verify_finality_update(
            &committee,
            data,
            fork_version,
            genesis_validators_root,
            min_participants,
        )?;
        if fin.beacon.slot <= self.finalized.beacon.slot {
            return Ok(());
        }
        if fin.beacon.slot / SLOTS_PER_PERIOD == self.period() + 1 {
            match self.next.take() {
                Some(n) => self.current = n,
                None => {
                    return Err(StoreError::Period {
                        sig: sig_slot / SLOTS_PER_PERIOD,
                        store: self.period(),
                    })
                }
            }
        }
        self.finalized = fin;
        Ok(())
    }
}

/// The beacon API JSON shapes (`/eth/v1/beacon/light_client/*`, `data` objects).
mod json {
    use super::*;
    use serde_json::Value;

    fn hex_n<const N: usize>(v: &Value, what: &'static str) -> Result<[u8; N], UpdateError> {
        let s = v.as_str().ok_or(UpdateError::Json(what))?;
        let b = alloy_primitives::hex::decode(s).map_err(|_| UpdateError::Json(what))?;
        b.try_into().map_err(|_| UpdateError::Json(what))
    }

    fn hex_vec(v: &Value, what: &'static str) -> Result<Vec<u8>, UpdateError> {
        let s = v.as_str().ok_or(UpdateError::Json(what))?;
        alloy_primitives::hex::decode(s).map_err(|_| UpdateError::Json(what))
    }

    pub(super) fn u64_of(v: &Value) -> Result<u64, UpdateError> {
        v.as_str()
            .and_then(|s| s.parse().ok())
            .ok_or(UpdateError::Json("integer"))
    }

    pub(super) fn roots(v: &Value) -> Result<Vec<[u8; 32]>, UpdateError> {
        v.as_array()
            .ok_or(UpdateError::Json("branch"))?
            .iter()
            .map(|r| hex_n::<32>(r, "branch"))
            .collect()
    }

    pub(super) fn committee(v: &Value) -> Result<SyncCommittee, UpdateError> {
        let pubkeys = v["pubkeys"]
            .as_array()
            .ok_or(UpdateError::Json("pubkeys"))?
            .iter()
            .map(|k| hex_n::<48>(k, "pubkey"))
            .collect::<Result<Vec<_>, _>>()?;
        if pubkeys.len() != SYNC_COMMITTEE_SIZE {
            return Err(LightError::CommitteeSize(pubkeys.len()).into());
        }
        Ok(SyncCommittee {
            pubkeys,
            aggregate_pubkey: hex_n::<48>(&v["aggregate_pubkey"], "aggregate_pubkey")?,
        })
    }

    pub(super) fn aggregate(v: &Value) -> Result<SyncAggregate, UpdateError> {
        Ok(SyncAggregate {
            bits: hex_n::<{ SYNC_COMMITTEE_SIZE / 8 }>(&v["sync_committee_bits"], "bits")?,
            signature: hex_n::<96>(&v["sync_committee_signature"], "signature")?,
        })
    }

    fn uint256_le(v: &Value) -> Result<[u8; 32], UpdateError> {
        let n: alloy_primitives::U256 = v
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or(UpdateError::Json("base_fee_per_gas"))?;
        Ok(n.to_le_bytes::<32>())
    }

    fn execution(v: &Value) -> Result<ExecutionHeader, UpdateError> {
        let extra = hex_vec(&v["extra_data"], "extra_data")?;
        if extra.len() > 32 {
            return Err(UpdateError::Json("extra_data"));
        }
        let extra_root = sha(
            &bytes_root(&extra),
            &u64_chunk(u64::try_from(extra.len()).unwrap_or(u64::MAX)),
        );
        let mut fee = [0u8; 32];
        fee[..20].copy_from_slice(&hex_n::<20>(&v["fee_recipient"], "fee_recipient")?);
        let block_number = u64_of(&v["block_number"])?;
        let block_hash = hex_n::<32>(&v["block_hash"], "block_hash")?;
        let roots = vec![
            hex_n::<32>(&v["parent_hash"], "parent_hash")?,
            fee,
            hex_n::<32>(&v["state_root"], "state_root")?,
            hex_n::<32>(&v["receipts_root"], "receipts_root")?,
            bytes_root(&hex_n::<256>(&v["logs_bloom"], "logs_bloom")?),
            hex_n::<32>(&v["prev_randao"], "prev_randao")?,
            u64_chunk(block_number),
            u64_chunk(u64_of(&v["gas_limit"])?),
            u64_chunk(u64_of(&v["gas_used"])?),
            u64_chunk(u64_of(&v["timestamp"])?),
            extra_root,
            uint256_le(&v["base_fee_per_gas"])?,
            block_hash,
            hex_n::<32>(&v["transactions_root"], "transactions_root")?,
            hex_n::<32>(&v["withdrawals_root"], "withdrawals_root")?,
            u64_chunk(u64_of(&v["blob_gas_used"])?),
            u64_chunk(u64_of(&v["excess_blob_gas"])?),
        ];
        Ok(ExecutionHeader {
            block_number,
            block_hash,
            roots,
        })
    }

    pub(super) fn light_header(v: &Value) -> Result<LightHeader, UpdateError> {
        let b = &v["beacon"];
        Ok(LightHeader {
            beacon: BeaconHeader {
                slot: u64_of(&b["slot"])?,
                proposer_index: u64_of(&b["proposer_index"])?,
                parent_root: hex_n::<32>(&b["parent_root"], "parent_root")?,
                state_root: hex_n::<32>(&b["state_root"], "state_root")?,
                body_root: hex_n::<32>(&b["body_root"], "body_root")?,
            },
            execution: execution(&v["execution"])?,
            execution_branch: roots(&v["execution_branch"])?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blst::min_pk::{AggregateSignature, SecretKey};

    fn setup(signers: usize) -> (BeaconHeader, SyncAggregate, Vec<[u8; 48]>) {
        let header = BeaconHeader {
            slot: 9,
            proposer_index: 3,
            ..Default::default()
        };
        let msg = sha(
            &header.hash_tree_root(),
            &sync_domain([1, 0, 0, 0], [7; 32]),
        );
        let mut committee = Vec::new();
        let mut sigs = Vec::new();
        let mut bits = [0u8; 64];
        for i in 0..SYNC_COMMITTEE_SIZE {
            let mut ikm = [0u8; 32];
            ikm[..8].copy_from_slice(&(u64::try_from(i).unwrap() + 1).to_le_bytes());
            let sk = SecretKey::key_gen(&ikm, &[]).unwrap();
            committee.push(sk.sk_to_pk().to_bytes());
            if i < signers {
                bits[i / 8] |= 1 << (i % 8);
                sigs.push(sk.sign(&msg, DST, &[]));
            }
        }
        let refs: Vec<&Signature> = sigs.iter().collect();
        let signature = AggregateSignature::aggregate(&refs, false)
            .unwrap()
            .to_signature()
            .to_bytes();
        (header, SyncAggregate { bits, signature }, committee)
    }

    #[test]
    fn good_signature_verifies_and_bad_header_is_rejected() {
        let (h, agg, c) = setup(400);
        assert_eq!(
            verify_sync_aggregate(&h, &agg, &c, [1, 0, 0, 0], [7; 32], 342),
            Ok(400)
        );
        let mut bad = h.clone();
        bad.slot += 1;
        assert_eq!(
            verify_sync_aggregate(&bad, &agg, &c, [1, 0, 0, 0], [7; 32], 342),
            Err(LightError::BadSignature)
        );
        assert_eq!(
            verify_sync_aggregate(&h, &agg, &c, [2, 0, 0, 0], [7; 32], 342),
            Err(LightError::BadSignature)
        );
    }

    #[test]
    fn too_few_participants_is_rejected() {
        let (h, agg, c) = setup(10);
        assert!(matches!(
            verify_sync_aggregate(&h, &agg, &c, [1, 0, 0, 0], [7; 32], 342),
            Err(LightError::TooFewParticipants(10, 342))
        ));
    }

    fn fixture(name: &str) -> serde_json::Value {
        let path = format!(
            "{}/../../conformance/vectors/beacon-light/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn hex32(s: &str) -> [u8; 32] {
        alloy_primitives::hex::decode(s.trim())
            .unwrap()
            .try_into()
            .unwrap()
    }

    /// Hoodi, 23 Nov 2026 (`conformance/vectors/beacon-light`, from a Lighthouse beacon API): the
    /// bootstrap at finalized root `bootstrap_root.txt` gives the period-541 committee, which signs
    /// the finality update of slot 4436141 (Fulu, fork version 0x70000910).
    #[test]
    fn hoodi_bootstrap_and_finality_update_verify() {
        let root_path = format!(
            "{}/../../conformance/vectors/beacon-light/bootstrap_root.txt",
            env!("CARGO_MANIFEST_DIR")
        );
        let root = hex32(&std::fs::read_to_string(root_path).unwrap());
        let gvr = hex32("212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f");
        let fulu = [0x70, 0x00, 0x09, 0x10];
        let boot = fixture("bootstrap.json");
        let (h, committee) = verify_bootstrap(root, &boot["data"]).unwrap();
        assert_eq!(h.beacon.slot, 4_436_064);

        let upd = fixture("finality.json");
        let fin = verify_finality_update(&committee, &upd["data"], fulu, gvr, 342).unwrap();
        assert_eq!(
            fin.beacon.hash_tree_root(),
            root,
            "the update finalizes the bootstrap block"
        );
        assert!(fin.execution.block_number > 0);

        // a wrong trusted root, a cut branch, another fork version and a changed header are refused
        assert_eq!(
            verify_bootstrap([0; 32], &boot["data"]),
            Err(UpdateError::WrongRoot)
        );
        let mut cut = boot["data"].clone();
        cut["current_sync_committee_branch"][0] =
            serde_json::json!(format!("0x{}", "00".repeat(32)));
        assert_eq!(
            verify_bootstrap(root, &cut),
            Err(UpdateError::BadBranch("current sync committee"))
        );
        assert_eq!(
            verify_finality_update(&committee, &upd["data"], [0x60, 0, 0x09, 0x10], gvr, 342),
            Err(UpdateError::Light(LightError::BadSignature))
        );
        let mut moved = upd["data"].clone();
        moved["finalized_header"]["beacon"]["proposer_index"] = serde_json::json!("1");
        assert_eq!(
            verify_finality_update(&committee, &moved, fulu, gvr, 342),
            Err(UpdateError::BadBranch("finality"))
        );
        let mut exec = upd["data"].clone();
        exec["attested_header"]["execution"]["gas_used"] = serde_json::json!("1");
        assert_eq!(
            verify_finality_update(&committee, &exec, fulu, gvr, 342),
            Err(UpdateError::BadExecutionBranch)
        );
    }

    /// The attested half of the Hoodi finality update is an optimistic update (#2554): it moves
    /// the head once, a repeat or a header at or below finalized is ignored, a bad signature is
    /// refused, and finalized does not move.
    #[test]
    fn hoodi_optimistic_update_moves_only_the_head() {
        let root_path = format!(
            "{}/../../conformance/vectors/beacon-light/bootstrap_root.txt",
            env!("CARGO_MANIFEST_DIR")
        );
        let root = hex32(&std::fs::read_to_string(root_path).unwrap());
        let gvr = hex32("212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f");
        let fulu = [0x70, 0x00, 0x09, 0x10];
        let (h, committee) = verify_bootstrap(root, &fixture("bootstrap.json")["data"]).unwrap();
        let fin = fixture("finality.json")["data"].clone();
        let opt = serde_json::json!({
            "attested_header": fin["attested_header"],
            "sync_aggregate": fin["sync_aggregate"],
            "signature_slot": fin["signature_slot"],
        });
        let mut store = Store::new(h, committee);
        let before = store.finalized.clone();
        assert_eq!(
            store.apply_optimistic_update(&opt, fulu, gvr, 342),
            Ok(true)
        );
        let head = store.optimistic.clone().unwrap();
        assert!(head.beacon.slot > before.beacon.slot);
        assert!(head.execution.block_number > before.execution.block_number);
        assert_eq!(store.finalized, before, "finalized does not move");
        assert_eq!(
            store.apply_optimistic_update(&opt, fulu, gvr, 342),
            Ok(false)
        );

        let mut bad = opt.clone();
        bad["attested_header"]["beacon"]["proposer_index"] = serde_json::json!("1");
        let mut fresh = Store::new(before.clone(), store.current.clone());
        assert_eq!(
            fresh.apply_optimistic_update(&bad, fulu, gvr, 342),
            Err(StoreError::Update(UpdateError::Light(
                LightError::BadSignature
            )))
        );
        assert_eq!(fresh.optimistic, None);

        let mut late = Store::new(before, store.current.clone());
        late.finalized.beacon.slot = head.beacon.slot;
        assert_eq!(
            late.apply_optimistic_update(&opt, fulu, gvr, 342),
            Ok(false)
        );
        assert_eq!(late.optimistic, None);
    }

    /// Hoodi period updates 540 and 541 (`updates.json`): update 540 names the bootstrap's
    /// period-541 committee as its next one; update 541, signed by that committee, gives the
    /// store the period-542 committee. A finality update that is not newer leaves the store.
    #[test]
    fn hoodi_period_updates_link_the_committees() {
        let root_path = format!(
            "{}/../../conformance/vectors/beacon-light/bootstrap_root.txt",
            env!("CARGO_MANIFEST_DIR")
        );
        let root = hex32(&std::fs::read_to_string(root_path).unwrap());
        let gvr = hex32("212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f");
        let fulu = [0x70, 0x00, 0x09, 0x10];
        let (h, committee) = verify_bootstrap(root, &fixture("bootstrap.json")["data"]).unwrap();
        let ups = fixture("updates.json");
        let (_, named) = next_committee(&ups[0]["data"]).unwrap();
        assert_eq!(
            named, committee,
            "update 540 names the period-541 committee"
        );

        let mut store = Store::new(h, committee.clone());
        assert_eq!(store.period(), 541);
        assert_eq!(
            store.apply_update(&ups[0]["data"], fulu, gvr, 1),
            Err(StoreError::Period {
                sig: 540,
                store: 541
            })
        );
        store.apply_update(&ups[1]["data"], fulu, gvr, 342).unwrap();
        let next = store.next_committee().unwrap();
        assert_ne!(next, &committee);
        let mut bad = ups[1]["data"].clone();
        bad["next_sync_committee"]["aggregate_pubkey"] =
            ups[0]["data"]["next_sync_committee"]["aggregate_pubkey"].clone();
        let mut s2 = Store::new(store.finalized.clone(), committee.clone());
        assert_eq!(
            s2.apply_update(&bad, fulu, gvr, 342),
            Err(StoreError::Update(UpdateError::BadBranch(
                "next sync committee"
            )))
        );
        let before = store.finalized.beacon.slot;
        store
            .apply_finality_update(&fixture("finality.json")["data"], fulu, gvr, 342)
            .unwrap();
        assert_eq!(store.finalized.beacon.slot, before);
    }
}
