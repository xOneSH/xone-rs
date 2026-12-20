//! A bundle of post-quantum signatures from one or more schemes of [`crate::pq_scheme::SCHEMES`],
//! bound by one domain-separated commitment. Each entry is one signer: a scheme id, its public key,
//! the message it signed and its signature. Entries are in canonical order, by scheme id and then
//! by the keccak256 of the public key, so one signer appears once and every node encodes one bundle
//! the same way.
//!
//! [`verify_aggregate`] checks the shape, the activation of every id, the commitment, and then
//! every signature with the verifier of its scheme. There is no shortcut: a bundle verifies only
//! when each of its signatures verifies. [`SuccinctPqProofBackend`] is where a succinct proof of
//! those checks can plug in later without a change to the wire format; no backend ships.
//!
//! Wire format (big-endian): `commitment(32) || u16 count || entries`, each entry
//! `u16 scheme || u32 len(msg) || msg || public key || signature`. Key and signature have the exact
//! sizes of the scheme, so they carry no length. Nothing may follow the last entry.

use alloy_primitives::{keccak256, Bytes, B256};
use thiserror::Error;

use crate::pq_scheme::{scheme, PqReject, PqScheme};

/// Label of the commitment preimage.
pub const AGGREGATE_LABEL: &[u8] = b"xone-pq-aggregate-v1";
/// Most entries of one bundle: one per seat of a 108-masternode set, with room.
pub const MAX_ENTRIES: usize = 128;
/// Most encoded bytes of one bundle, checked before any hash or verify.
pub const BYTE_CAP: usize = 2 * 1024 * 1024;
/// Commitment and entry count.
const HEAD: usize = 32 + 2;
/// Scheme id and message length.
const ENTRY_HEAD: usize = 2 + 4;

/// One signer of a bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqAggregateEntry {
    pub scheme: u16,
    pub public_key: Bytes,
    pub message: Bytes,
    pub signature: Bytes,
}

impl PqAggregateEntry {
    /// The canonical order key: two entries with one key under one scheme are one signer.
    pub fn signer(&self) -> (u16, B256) {
        (self.scheme, keccak256(&self.public_key))
    }

    fn encoded_len(&self) -> usize {
        ENTRY_HEAD + self.message.len() + self.public_key.len() + self.signature.len()
    }
}

/// Signatures of one or more schemes and the commitment that binds them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqAggregate {
    pub commitment: B256,
    pub entries: Vec<PqAggregateEntry>,
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum AggregateError {
    #[error("the bundle has no entry")]
    Empty,
    #[error("the bundle has {0} entries, above {MAX_ENTRIES}")]
    TooMany(usize),
    #[error("the bundle is {0} bytes, above {BYTE_CAP}")]
    TooLarge(usize),
    #[error("the bundle does not decode: {0}")]
    Encoding(&'static str),
    #[error("entry {0}: id {1:#06x} is not a PQ signature scheme with a verifier")]
    UnknownScheme(usize, u16),
    #[error("entry {0}: id {1:#06x} is not active")]
    Inactive(usize, u16),
    #[error("entry {0}: the key or signature length is not the scheme's")]
    Length(usize),
    #[error("entry {0}: the signer is already in the bundle")]
    Duplicate(usize),
    #[error("entry {0}: the entries are not in canonical order")]
    Order(usize),
    #[error("the commitment does not bind the entries")]
    Commitment,
    #[error("entry {0}: the signature is refused ({1:?})")]
    Signature(usize, PqReject),
}

/// `keccak256(AGGREGATE_LABEL || u16 count || per entry: u16 scheme || keccak256(public key) ||
/// keccak256(msg))`. The order of the entries is part of it.
pub fn commitment(entries: &[PqAggregateEntry]) -> B256 {
    let count = u16::try_from(entries.len()).unwrap_or(u16::MAX);
    let mut pre = Vec::with_capacity(AGGREGATE_LABEL.len() + 2 + entries.len() * 66);
    pre.extend_from_slice(AGGREGATE_LABEL);
    pre.extend_from_slice(&count.to_be_bytes());
    for e in entries {
        pre.extend_from_slice(&e.scheme.to_be_bytes());
        pre.extend_from_slice(keccak256(&e.public_key).as_slice());
        pre.extend_from_slice(keccak256(&e.message).as_slice());
    }
    keccak256(pre)
}

impl PqAggregate {
    /// Puts `entries` in canonical order and commits to them. Checks the shape (count, byte cap,
    /// known ids, exact sizes, one entry per signer); verifies no signature.
    pub fn new(mut entries: Vec<PqAggregateEntry>) -> Result<Self, AggregateError> {
        entries.sort_by_cached_key(PqAggregateEntry::signer);
        let agg = Self {
            commitment: commitment(&entries),
            entries,
        };
        agg.check_shape()?;
        Ok(agg)
    }

    /// Bytes of [`Self::encode`].
    pub fn encoded_len(&self) -> usize {
        self.entries
            .iter()
            .fold(HEAD, |n, e| n.saturating_add(e.encoded_len()))
    }

    /// Count, byte cap, known ids with exact sizes, then strict canonical order.
    fn check_shape(&self) -> Result<(), AggregateError> {
        let n = self.entries.len();
        if n == 0 {
            return Err(AggregateError::Empty);
        }
        if n > MAX_ENTRIES {
            return Err(AggregateError::TooMany(n));
        }
        let len = self.encoded_len();
        if len > BYTE_CAP {
            return Err(AggregateError::TooLarge(len));
        }
        let mut last: Option<(u16, B256)> = None;
        for (i, e) in self.entries.iter().enumerate() {
            let s = scheme(e.scheme).ok_or(AggregateError::UnknownScheme(i, e.scheme))?;
            if e.public_key.len() != s.public_key || e.signature.len() != s.signature {
                return Err(AggregateError::Length(i));
            }
            let key = e.signer();
            match last {
                Some(prev) if prev == key => return Err(AggregateError::Duplicate(i)),
                Some(prev) if prev > key => return Err(AggregateError::Order(i)),
                _ => last = Some(key),
            }
        }
        Ok(())
    }

    /// The wire bytes. Refuses a bundle whose shape [`Self::new`] would refuse.
    pub fn encode(&self) -> Result<Vec<u8>, AggregateError> {
        self.check_shape()?;
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(self.commitment.as_slice());
        let count = u16::try_from(self.entries.len())
            .map_err(|_| AggregateError::TooMany(self.entries.len()))?;
        out.extend_from_slice(&count.to_be_bytes());
        for e in &self.entries {
            let len = u32::try_from(e.message.len())
                .map_err(|_| AggregateError::TooLarge(self.encoded_len()))?;
            out.extend_from_slice(&e.scheme.to_be_bytes());
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&e.message);
            out.extend_from_slice(&e.public_key);
            out.extend_from_slice(&e.signature);
        }
        Ok(out)
    }

    /// Strict decode: the byte cap first, then every field, nothing after the last entry, then the
    /// shape. The commitment is read, not checked: [`verify_aggregate`] checks it.
    pub fn decode(b: &[u8]) -> Result<Self, AggregateError> {
        if b.len() > BYTE_CAP {
            return Err(AggregateError::TooLarge(b.len()));
        }
        let short = AggregateError::Encoding("short input");
        let (head, mut rest) = b.split_at_checked(HEAD).ok_or(short.clone())?;
        let (commitment, count) = head.split_at(32);
        let count = usize::from(u16::from_be_bytes([count[0], count[1]]));
        if count == 0 {
            return Err(AggregateError::Empty);
        }
        if count > MAX_ENTRIES {
            return Err(AggregateError::TooMany(count));
        }
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let (eh, r) = rest.split_at_checked(ENTRY_HEAD).ok_or(short.clone())?;
            let id = u16::from_be_bytes([eh[0], eh[1]]);
            let msg_len = usize::try_from(u32::from_be_bytes([eh[2], eh[3], eh[4], eh[5]]))
                .map_err(|_| short.clone())?;
            let s = scheme(id).ok_or(AggregateError::UnknownScheme(i, id))?;
            let (msg, r) = r.split_at_checked(msg_len).ok_or(short.clone())?;
            let (pk, r) = r.split_at_checked(s.public_key).ok_or(short.clone())?;
            let (sig, r) = r.split_at_checked(s.signature).ok_or(short.clone())?;
            entries.push(PqAggregateEntry {
                scheme: id,
                public_key: Bytes::copy_from_slice(pk),
                message: Bytes::copy_from_slice(msg),
                signature: Bytes::copy_from_slice(sig),
            });
            rest = r;
        }
        if !rest.is_empty() {
            return Err(AggregateError::Encoding("bytes after the last entry"));
        }
        let agg = Self {
            commitment: B256::from_slice(commitment),
            entries,
        };
        agg.check_shape()?;
        Ok(agg)
    }

    /// The sum of each entry's verify gas (`PqSchemeInfo::verify_gas_at` of its message), or `None`
    /// when an entry's scheme has no EVM verifier. `fixed` is the `pqFixedVerifyBlock` rule of the
    /// block: the measured ML-DSA-87 and ML-DSA-44 base from it, the placeholder before it, as for
    /// `0x0026`, `0x0101` and type `0x50`.
    pub fn verify_gas(&self, fixed: bool) -> Option<u64> {
        self.entries.iter().try_fold(0u64, |sum, e| {
            Some(sum.saturating_add(scheme(e.scheme)?.verify_gas_at(e.message.len(), fixed)?))
        })
    }
}

/// Verifies `agg`: the shape; then for each entry that `active(id)` holds and that `verifier(id)`
/// gives a verifier of that id; then that the commitment is the one of the entries; then every
/// signature. Every check must pass. A shipping build passes [`crate::never_active`], which
/// refuses every bundle.
pub fn verify_aggregate(
    agg: &PqAggregate,
    verifier: &dyn Fn(u16) -> Option<&'static dyn PqScheme>,
    active: &dyn Fn(u16) -> bool,
) -> Result<(), AggregateError> {
    agg.check_shape()?;
    let mut verifiers = Vec::with_capacity(agg.entries.len());
    for (i, e) in agg.entries.iter().enumerate() {
        if !active(e.scheme) {
            return Err(AggregateError::Inactive(i, e.scheme));
        }
        let v = verifier(e.scheme)
            .filter(|v| v.info().id == e.scheme)
            .ok_or(AggregateError::UnknownScheme(i, e.scheme))?;
        verifiers.push(v);
    }
    if commitment(&agg.entries) != agg.commitment {
        return Err(AggregateError::Commitment);
    }
    for (i, (e, v)) in agg.entries.iter().zip(verifiers).enumerate() {
        v.verify(&e.public_key, &e.message, &e.signature)
            .map_err(|r| AggregateError::Signature(i, r))?;
    }
    Ok(())
}

/// Where a succinct proof (a STARK or SNARK) of the signature checks of a bundle can plug in: it
/// verifies `proof` against the commitment and the signer list of the bundle, so the entries and
/// the commitment above stay as they are. No backend ships, and [`verify_aggregate`] never asks
/// one: today every bundle is checked signature by signature.
pub trait SuccinctPqProofBackend {
    fn verify(
        &self,
        commitment: &B256,
        signers: &[(u16, B256)],
        proof: &[u8],
    ) -> Result<(), PqReject>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_scheme::{
        PqSchemeInfo, FALCON_512, LEAN_XMSS_2L16, ML_DSA_44, ML_DSA_65, SLH_DSA_SHA2_128S,
    };

    /// A verifier that reports the row `.0` and accepts every signature.
    struct AcceptsAll(&'static PqSchemeInfo);

    impl PqScheme for AcceptsAll {
        fn info(&self) -> &'static PqSchemeInfo {
            self.0
        }
        fn verify(&self, _: &[u8], _: &[u8], _: &[u8]) -> Result<(), PqReject> {
            Ok(())
        }
    }

    static ACCEPTS: [AcceptsAll; 3] = [
        AcceptsAll(&ML_DSA_65),
        AcceptsAll(&ML_DSA_44),
        AcceptsAll(&FALCON_512),
    ];

    /// The lookup may give a verifier of another id: `verify_aggregate` refuses the entry as
    /// `UnknownScheme` and does not run that verifier on it.
    #[test]
    fn a_verifier_of_another_scheme_is_refused_as_unknown() {
        let agg = mixed();
        let own = |id: u16| -> Option<&'static dyn PqScheme> {
            ACCEPTS
                .iter()
                .find(|v| v.0.id == id)
                .map(|v| -> &'static dyn PqScheme { v })
        };
        assert_eq!(verify_aggregate(&agg, &own, &|_| true), Ok(()));
        let another = |_: u16| -> Option<&'static dyn PqScheme> { Some(&ACCEPTS[1]) };
        assert_eq!(
            verify_aggregate(&agg, &another, &|_| true),
            Err(AggregateError::UnknownScheme(0, ML_DSA_65.id))
        );
        let shifted = |id: u16| -> Option<&'static dyn PqScheme> {
            own(if id == FALCON_512.id {
                ML_DSA_44.id
            } else {
                id
            })
        };
        assert_eq!(
            verify_aggregate(&agg, &shifted, &|_| true),
            Err(AggregateError::UnknownScheme(3, FALCON_512.id))
        );
    }

    /// An entry with the scheme's exact sizes. Shape tests only: nothing here verifies.
    fn entry(id: u16, key: u8, msg: &[u8]) -> PqAggregateEntry {
        let s = scheme(id).unwrap();
        PqAggregateEntry {
            scheme: id,
            public_key: vec![key; s.public_key].into(),
            message: Bytes::copy_from_slice(msg),
            signature: vec![0xAB; s.signature].into(),
        }
    }

    fn mixed() -> PqAggregate {
        PqAggregate::new(vec![
            entry(FALCON_512.id, 1, b"m1"),
            entry(ML_DSA_65.id, 2, b"m2"),
            entry(ML_DSA_44.id, 3, b""),
            entry(ML_DSA_65.id, 4, b"m4"),
        ])
        .unwrap()
    }

    #[test]
    fn new_sorts_by_scheme_then_key_hash_and_round_trips() {
        let agg = mixed();
        let keys: Vec<_> = agg.entries.iter().map(PqAggregateEntry::signer).collect();
        assert!(keys.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(agg.entries[0].scheme, ML_DSA_65.id);
        assert_eq!(agg.entries[3].scheme, FALCON_512.id);
        let b = agg.encode().unwrap();
        assert_eq!(b.len(), agg.encoded_len());
        assert_eq!(PqAggregate::decode(&b).unwrap(), agg);
    }

    /// The commitment preimage, written out apart from the code: label, count, then per entry the
    /// id, the key hash and the message hash.
    #[test]
    fn commitment_is_pinned_to_its_preimage() {
        let agg = mixed();
        let mut pre = b"xone-pq-aggregate-v1".to_vec();
        pre.extend_from_slice(&[0, 4]);
        for e in &agg.entries {
            pre.extend_from_slice(&e.scheme.to_be_bytes());
            pre.extend_from_slice(keccak256(&e.public_key).as_slice());
            pre.extend_from_slice(keccak256(&e.message).as_slice());
        }
        assert_eq!(agg.commitment, keccak256(pre));
        let mut other = agg.entries.clone();
        other[0].message = Bytes::from_static(b"other");
        assert_ne!(commitment(&other), agg.commitment);
    }

    #[test]
    fn decode_refuses_every_truncation_and_a_trailing_byte() {
        let b = mixed().encode().unwrap();
        for cut in [0, 1, HEAD - 1, HEAD, HEAD + 1, b.len() / 2, b.len() - 1] {
            assert!(
                matches!(
                    PqAggregate::decode(&b[..cut]),
                    Err(AggregateError::Encoding(_))
                ),
                "cut {cut}"
            );
        }
        let mut long = b.clone();
        long.push(0);
        assert_eq!(
            PqAggregate::decode(&long),
            Err(AggregateError::Encoding("bytes after the last entry"))
        );
    }

    #[test]
    fn shape_refusals() {
        assert_eq!(PqAggregate::new(vec![]), Err(AggregateError::Empty));
        let dup = vec![entry(ML_DSA_65.id, 7, b"a"), entry(ML_DSA_65.id, 7, b"b")];
        assert_eq!(PqAggregate::new(dup), Err(AggregateError::Duplicate(1)));
        let mut short = entry(ML_DSA_65.id, 7, b"a");
        short.signature = vec![0; ML_DSA_65.signature - 1].into();
        assert_eq!(
            PqAggregate::new(vec![short]),
            Err(AggregateError::Length(0))
        );
        let mut long = entry(ML_DSA_44.id, 7, b"a");
        long.public_key = vec![0; ML_DSA_44.public_key + 1].into();
        assert_eq!(PqAggregate::new(vec![long]), Err(AggregateError::Length(0)));
        let mut kem = entry(ML_DSA_65.id, 7, b"a");
        kem.scheme = 0x0005;
        assert_eq!(
            PqAggregate::new(vec![kem]),
            Err(AggregateError::UnknownScheme(0, 5))
        );
        let many: Vec<_> = (0..=MAX_ENTRIES)
            .map(|i| {
                let mut e = entry(ML_DSA_44.id, 0, b"");
                e.public_key = keccak256(i.to_be_bytes()).repeat(41).into();
                e
            })
            .collect();
        assert_eq!(
            PqAggregate::new(many),
            Err(AggregateError::TooMany(MAX_ENTRIES + 1))
        );
        let big: Vec<_> = (0..MAX_ENTRIES)
            .map(|i| entry(SLH_DSA_SHA2_128S.id, u8::try_from(i).unwrap(), &[0; 9_000]))
            .collect();
        assert!(matches!(
            PqAggregate::new(big),
            Err(AggregateError::TooLarge(_))
        ));
    }

    /// A hand-built bundle out of order is refused at encode, decode and verify.
    #[test]
    fn out_of_order_entries_are_refused_everywhere() {
        let mut agg = mixed();
        agg.entries.swap(0, 1);
        agg.commitment = commitment(&agg.entries);
        assert_eq!(agg.encode(), Err(AggregateError::Order(1)));
        assert_eq!(
            verify_aggregate(&agg, &|_| None, &|_| true),
            Err(AggregateError::Order(1))
        );
    }

    #[test]
    fn decode_checks_the_cap_before_reading() {
        let b = vec![0u8; BYTE_CAP + 1];
        assert_eq!(
            PqAggregate::decode(&b),
            Err(AggregateError::TooLarge(BYTE_CAP + 1))
        );
        let mut zero = vec![0u8; HEAD];
        assert_eq!(PqAggregate::decode(&zero), Err(AggregateError::Empty));
        zero[33] = 129;
        assert_eq!(
            PqAggregate::decode(&zero),
            Err(AggregateError::TooMany(129))
        );
    }

    /// Activation is checked before any verifier is asked, and a shipping build refuses all.
    #[test]
    fn never_active_and_a_missing_verifier_refuse() {
        let agg = mixed();
        assert_eq!(
            verify_aggregate(&agg, &|_| None, &crate::never_active),
            Err(AggregateError::Inactive(0, ML_DSA_65.id))
        );
        assert_eq!(
            verify_aggregate(&agg, &|_| None, &|_| true),
            Err(AggregateError::UnknownScheme(0, ML_DSA_65.id))
        );
    }

    #[test]
    fn verify_gas_sums_entries_and_needs_an_evm_verifier() {
        let agg = mixed();
        // ML-DSA-65 twice (2-byte messages), ML-DSA-44 (empty), Falcon-512 (2 bytes)
        assert_eq!(agg.verify_gas(false), Some(16_006 * 2 + 12_000 + 16_006));
        // from pqFixedVerifyBlock ML-DSA-44 is 13,000; the others do not move
        assert_eq!(agg.verify_gas(true), Some(16_006 * 2 + 13_000 + 16_006));
        let lean = PqAggregate::new(vec![entry(LEAN_XMSS_2L16.id, 1, b"x")]).unwrap();
        assert_eq!(lean.verify_gas(false), None);
        assert_eq!(lean.verify_gas(true), None);
    }
}
