//! XDPoS V2 consensus types (geth-XDC `core/types/consensus_v2.go`). Each is an
//! RLP list of its fields in struct order; the decoders reject a list with a
//! missing or extra element and any non-canonical integer.

use alloy_primitives::{Bytes, B256};
use alloy_rlp::{Decodable, Encodable, RlpDecodable, RlpEncodable};
use thiserror::Error;

/// A signature is an opaque byte string at this level; the V2 vote path checks it.
type Signature = Bytes;

/// `BlockInfo`: block reference used by votes and certificates.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct BlockInfo {
    pub hash: B256,
    pub round: u64,
    pub number: u64,
}

/// `Vote`: the unexported `signer` field is not part of the encoding.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Vote {
    pub proposed_block_info: BlockInfo,
    pub signature: Signature,
    pub gap_number: u64,
}

/// `Timeout`.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Timeout {
    pub round: u64,
    pub signature: Signature,
    pub gap_number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct QuorumCert {
    pub proposed_block_info: BlockInfo,
    pub signatures: Vec<Signature>,
    pub gap_number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct TimeoutCert {
    pub round: u64,
    pub signatures: Vec<Signature>,
    pub gap_number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct SyncInfo {
    pub highest_quorum_cert: QuorumCert,
    pub highest_timeout_cert: TimeoutCert,
}

/// `ExtraFields_v2`. In a header, `extra_data` is the version byte `2` followed
/// by this struct's RLP.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct ExtraFieldsV2 {
    pub round: u64,
    pub quorum_cert: QuorumCert,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExtraV2Error {
    #[error("extra data is empty")]
    Empty,
    #[error("extra field is too long: {0} bytes")]
    TooLong(usize),
    #[error("consensus version {0} is not 2")]
    Version(u8),
    #[error("{0} trailing bytes after the V2 extra fields")]
    TrailingBytes(usize),
    #[error("invalid V2 extra fields: {0}")]
    Rlp(#[from] alloy_rlp::Error),
    /// PQ devnet only: the QC has more signatures or signature bytes than the active limits.
    #[error("quorum certificate over the PQ limits: {0} signatures")]
    CertTooLarge(usize),
}

/// Longest V2 extra field the canonical client decodes (`utils.go`, 20 KiB).
pub const MAX_V2_EXTRA_SIZE: usize = 20 * 1024;

/// The least V2 extra cap of a chain with a PQ row, 200 KiB (204,800 B), the value every
/// client of a PQ network applies. It holds a hybrid ML-DSA-65 QC of up to 60 signatures, so a
/// small masternode set (7 and more) is not held to the classical 20 KiB. Active limits for a
/// larger set raise it ([`crate::pq_limits::Limits::v2_extra`]); a chain without a PQ row keeps
/// [`MAX_V2_EXTRA_SIZE`].
pub const MIN_PQ_V2_EXTRA_SIZE: usize = 200 * 1024;

impl ExtraFieldsV2 {
    /// `DecodeBytesExtraFields`: version byte, then exactly one RLP value. Under active PQ
    /// limits ([`crate::pq_limits::active`]) the size cap and the QC checks are theirs.
    pub fn decode_extra(extra: &[u8]) -> Result<Self, ExtraV2Error> {
        Self::decode_extra_with(extra, crate::pq_limits::active().as_ref())
    }

    /// [`Self::decode_extra`] for the header of block `number`: the PQ limits apply only from
    /// their first block ([`crate::pq_limits::active_at`]), so below it the cap is 20 KiB.
    pub fn decode_extra_at(extra: &[u8], number: u64) -> Result<Self, ExtraV2Error> {
        Self::decode_extra_with(extra, crate::pq_limits::active_at(number).as_ref())
    }

    /// [`Self::decode_extra`] under `pq` limits (`None`: classical, `MAX_V2_EXTRA_SIZE`; with
    /// limits, their `v2_extra` and at least `MIN_PQ_V2_EXTRA_SIZE`). With limits, the QC item
    /// count and signature bytes are checked here, before any verification.
    pub fn decode_extra_with(
        extra: &[u8],
        pq: Option<&crate::pq_limits::Limits>,
    ) -> Result<Self, ExtraV2Error> {
        let (&version, mut rlp) = extra.split_first().ok_or(ExtraV2Error::Empty)?;
        let cap = pq.map_or(MAX_V2_EXTRA_SIZE, |l| l.v2_extra.max(MIN_PQ_V2_EXTRA_SIZE));
        if extra.len() > cap {
            return Err(ExtraV2Error::TooLong(extra.len()));
        }
        if version != 2 {
            return Err(ExtraV2Error::Version(version));
        }
        let decoded = Self::decode(&mut rlp)?;
        if let Some(l) = pq {
            let sigs = &decoded.quorum_cert.signatures;
            if !l.cert_fits(sigs) {
                return Err(ExtraV2Error::CertTooLarge(sigs.len()));
            }
        }
        match rlp.len() {
            0 => Ok(decoded),
            n => Err(ExtraV2Error::TrailingBytes(n)),
        }
    }

    /// `EncodeToBytes`: the `extra_data` of a V2 header.
    pub fn encode_extra(&self) -> Vec<u8> {
        let mut out = vec![2];
        self.encode(&mut out);
        out
    }
}
