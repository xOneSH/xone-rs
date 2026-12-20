//! Algorithm- and domain-separated signature interfaces (track A).
//!
//! Nothing here changes a consensus or wire byte. `Secp256k1Keccak` is the only
//! active algorithm and its verifier is a thin wrapper over [`ecrecover`]: the
//! digest and the 65-byte `r || s || v` signature are passed through unchanged,
//! and the [`Domain`] is not mixed into the digest. Today's domain separation is
//! whatever each caller already hashes (the tx type byte, the RLP layout), as
//! listed in `docs/pq/inventory.md`.
//!
//! Not covered by this wrapper, on purpose (it is bit-for-bit `ecrecover`):
//! the low-S rule geth applies to transactions and to V2 vote and timeout
//! signatures, and the 7702 authorization checks. A caller that needs them adds
//! them; see the "Notes" column of the inventory for the geth lines.
//!
//! A recoverable signature is an ECDSA property. A PQ scheme such as ML-DSA does
//! not recover a public key, so [`Verifier`] fits only schemes that do. The single
//! interface for a non-recoverable scheme is `PqVerifier(ctx, msg, key, sig)` in
//! `crypto_hybrid`, which checks against a key that is already registered. Reserved PQ ids
//! ([`AlgorithmId::RESERVED_PQ`]) are named but refused until a hard fork activates
//! them; no PQ algorithm ships in this crate.

use alloy_primitives::{Address, Bytes, B256};
use thiserror::Error;

use crate::pq_scheme::SCHEMES;
use crate::seal::{ecrecover, SealError};

/// Signature algorithm and hash binding, as a stable `u16` for later wire use.
///
/// Proposed numbering, not a protocol decision: `0` is invalid, `1` is the
/// secp256k1 ECDSA recoverable signature over a 32-byte Keccak-256 digest used by
/// XDC today. Every id except `1` is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum AlgorithmId {
    Secp256k1Keccak = 1,
}

impl AlgorithmId {
    /// Ids reserved for the post-quantum schemes of the roadmap, so that no other
    /// use takes them. Reserved is not active: [`Self::from_id`] refuses every one of them with
    /// [`CryptoError::Reserved`] until a hard fork activates it. Sources: FIPS 203
    /// (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST IR 8547 Tables 3 and 5,
    /// and the leanXMSS pins in `docs/pq/algorithm-ids.md`. The ML-DSA categories are
    /// those of the scheme; the PQ part signs the whole preimage (`docs/pq/hybrid.md`).
    /// Id `0x0006` names the older leanXMSS profile (32-byte key, 2,404-byte signature). The
    /// 144-bit one-tree profile (36-byte key, 1,894-byte signature) has no id in this list.
    /// The signature rows are [`crate::pq_scheme::SCHEMES`] in id order, then ML-KEM-768.
    pub const RESERVED_PQ: [(u16, &'static str); SCHEMES.len() + 1] = {
        let mut out = [(
            0x0005,
            "ML-KEM-768 (FIPS 203, category 3; key establishment, not a signature)",
        ); SCHEMES.len() + 1];
        let mut i = 0;
        while i < SCHEMES.len() {
            out[i] = (SCHEMES[i].id, SCHEMES[i].name);
            i += 1;
        }
        out
    };

    pub fn id(self) -> u16 {
        #[allow(clippy::as_conversions)]
        // fieldless #[repr(u16)] enum: the cast is the discriminant
        let id = self as u16;
        id
    }

    /// Only id `1` converts. Reserved and unassigned ids return errors.
    pub fn from_id(id: u16) -> Result<Self, CryptoError> {
        match id {
            1 => Ok(Self::Secp256k1Keccak),
            id if Self::RESERVED_PQ.iter().any(|(r, _)| *r == id) => Err(CryptoError::Reserved(id)),
            id => Err(CryptoError::UnknownAlgorithm(id)),
        }
    }
}

/// What a signature is for. Each variant is one row group of `docs/pq/inventory.md`.
/// secp256k1 ignores the domain; a later algorithm can bind it (for example as the
/// FIPS 204 context string, at most 255 bytes) without a caller change.
// One list drives the enum, `tag` and `ALL`, so a variant cannot be added to one and forgotten in
// another. `Variant = "tag"`.
macro_rules! domains {
    ($($(#[$doc:meta])* $v:ident = $tag:literal,)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Domain {
            $($(#[$doc])* $v,)*
        }

        impl Domain {
            /// Every domain, in declaration order.
            pub const ALL: &'static [Domain] = &[$(Domain::$v),*];

            /// Stable ASCII tag for algorithms that bind a context. Not used by secp256k1.
            pub fn tag(self) -> &'static str {
                match self {
                    $(Self::$v => $tag,)*
                }
            }
        }
    };
}

domains! {
    /// Pre-EIP-155 legacy transaction (Frontier and Homestead signers).
    TxLegacy = "xone/tx-legacy",
    /// EIP-155 legacy transaction. The 0x89 and 0x90 special transactions are signed
    /// as these at the pin, so [`Domain::SignTx`] has the same digest bytes today.
    TxEip155 = "xone/tx-eip155",
    /// Typed transactions: EIP-2930, EIP-1559, EIP-4844 and EIP-7702 (type byte prefix).
    TxTyped = "xone/tx-typed",
    /// EIP-7702 authorization tuple (`0x05` prefix).
    Eip7702Auth = "xone/eip7702-auth",
    /// V1 block creator seal (M1), signature in the last 65 bytes of `extra_data`.
    SealV1 = "xone/seal-v1",
    /// V1 double-validation signature (M2) in `validator`. Same digest as `SealV1`.
    ValidatorV1 = "xone/validator-v1",
    /// V2 block proposer signature in `validator`.
    SealV2 = "xone/seal-v2",
    /// V2 vote.
    VoteV2 = "xone/vote-v2",
    /// V2 timeout.
    TimeoutV2 = "xone/timeout-v2",
    /// V2 SyncInfo. It has no signature of its own at the pin (it carries a QC and
    /// a TC whose signatures use `VoteV2` and `TimeoutV2`); reserved so that a
    /// future SyncInfo signature cannot reuse another domain.
    SyncInfoV2 = "xone/syncinfo-v2",
    /// Masternode sign and randomize transactions to 0x89 and 0x90 (see `TxEip155`).
    SignTx = "xone/sign-tx",
    /// RLPx handshake signature (ephemeral key over the static shared secret and nonce).
    Rlpx = "xone/rlpx",
    /// discv4 packet signature.
    Discv4 = "xone/discv4",
    /// ENR "v4" identity scheme record signature.
    EnrV4 = "xone/enr-v4",
    /// Off-chain EIP-191 personal message (`personal_sign`, version byte `0x45`). A wallet
    /// concern: no node path signs it, and the custody listener refuses it.
    PersonalMessage = "xone/personal-message",
    /// Off-chain EIP-712 typed data (version byte `0x01`). Same remarks as `PersonalMessage`.
    TypedData = "xone/typed-data",
}

/// A signature tagged with its algorithm, so a verifier never guesses by length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub algorithm: AlgorithmId,
    pub bytes: Bytes,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("signature algorithm {got:?} is not the verifier's {expected:?}")]
    WrongAlgorithm {
        expected: AlgorithmId,
        got: AlgorithmId,
    },
    #[error("algorithm id {0} is unassigned")]
    UnknownAlgorithm(u16),
    #[error("algorithm id {0} is reserved for a post-quantum scheme that is not active")]
    Reserved(u16),
    #[error("the signature does not verify against the public key")]
    Mismatch,
    #[error(transparent)]
    Recover(#[from] SealError),
    #[error("signing failed")]
    Sign,
    #[error("hybrid signature: {0}")]
    HybridEncoding(&'static str),
    #[error("secp256k1 signature is not low-S (s in 1..=N/2, v in 0 or 1)")]
    NotLowS,
}

pub trait Signer {
    fn algorithm(&self) -> AlgorithmId;
    fn sign(&self, domain: Domain, digest: &B256) -> Result<Signature, CryptoError>;
}

/// A public key tagged with its algorithm. For [`AlgorithmId::Secp256k1Keccak`] the bytes are the
/// 20-byte address (the key as XDC registers it today: masternode lists, `from`, peer ids map to
/// it); a PQ scheme will carry its encoded public key here (ML-DSA-65: 1,952 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub algorithm: AlgorithmId,
    pub bytes: Bytes,
}

pub trait Verifier {
    fn algorithm(&self) -> AlgorithmId;
    /// Recoverable schemes only (secp256k1). A PQ scheme cannot recover a key; it uses
    /// `PqVerifier`.
    fn recover(
        &self,
        domain: Domain,
        digest: &B256,
        sig: &Signature,
    ) -> Result<Address, CryptoError>;
}

/// The only active verifier: the existing [`ecrecover`], unchanged.
#[derive(Debug, Clone, Copy, Default)]
pub struct Secp256k1Verifier;

impl Verifier for Secp256k1Verifier {
    fn algorithm(&self) -> AlgorithmId {
        AlgorithmId::Secp256k1Keccak
    }

    fn recover(
        &self,
        _domain: Domain,
        digest: &B256,
        sig: &Signature,
    ) -> Result<Address, CryptoError> {
        if sig.algorithm != self.algorithm() {
            return Err(CryptoError::WrongAlgorithm {
                expected: self.algorithm(),
                got: sig.algorithm,
            });
        }
        Ok(ecrecover(digest, &sig.bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::keccak256;
    use k256::ecdsa::SigningKey;

    /// Test-only signer: no key handling ships in this crate (custody is in xone-signer).
    struct TestSigner(SigningKey);

    impl Signer for TestSigner {
        fn algorithm(&self) -> AlgorithmId {
            AlgorithmId::Secp256k1Keccak
        }
        fn sign(&self, _domain: Domain, digest: &B256) -> Result<Signature, CryptoError> {
            let (sig, id) = self
                .0
                .sign_prehash_recoverable(digest.as_slice())
                .map_err(|_| CryptoError::Sign)?;
            let mut bytes = sig.to_bytes().to_vec();
            bytes.push(id.to_byte());
            Ok(Signature {
                algorithm: self.algorithm(),
                bytes: bytes.into(),
            })
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "libsecp256k1 is C, which miri cannot run")]
    fn sign_then_recover_is_domain_independent_and_matches_ecrecover() {
        let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let want = Address::from_slice(
            &keccak256(&key.verifying_key().to_encoded_point(false).as_bytes()[1..])[12..],
        );
        let digest = keccak256(b"digest");
        let signer = TestSigner(key);
        let first = signer.sign(Domain::SealV1, &digest).unwrap();
        for d in Domain::ALL.iter().copied() {
            // ECDSA with RFC 6979 is deterministic: the domain changes no byte.
            assert_eq!(signer.sign(d, &digest).unwrap(), first, "{d:?}");
            let got = Secp256k1Verifier.recover(d, &digest, &first).unwrap();
            assert_eq!(got, want, "{d:?}");
            assert_eq!(got, ecrecover(&digest, &first.bytes).unwrap());
        }
    }

    /// The tags are the FIPS 204 context strings of signed artifacts: a change of any of them
    /// invalidates every signature made under it, so each is pinned here.
    #[test]
    fn domain_tags_are_stable() {
        let got: Vec<_> = Domain::ALL.iter().map(|d| d.tag()).collect();
        assert_eq!(
            got,
            [
                "xone/tx-legacy",
                "xone/tx-eip155",
                "xone/tx-typed",
                "xone/eip7702-auth",
                "xone/seal-v1",
                "xone/validator-v1",
                "xone/seal-v2",
                "xone/vote-v2",
                "xone/timeout-v2",
                "xone/syncinfo-v2",
                "xone/sign-tx",
                "xone/rlpx",
                "xone/discv4",
                "xone/enr-v4",
                "xone/personal-message",
                "xone/typed-data",
            ]
        );
    }

    /// A tag is framed as `u8(len) || tag` in the fork digest, so it must fit a byte; and no tag
    /// may be a prefix of another, so a bare `tag || payload` reading stays unambiguous.
    #[test]
    fn tags_are_nonempty_ascii_unique_and_prefix_free() {
        let tags: Vec<_> = Domain::ALL.iter().map(|d| d.tag()).collect();
        assert!(tags
            .iter()
            .all(|t| !t.is_empty() && t.is_ascii() && t.len() <= 255));
        for (i, a) in tags.iter().enumerate() {
            for (j, b) in tags.iter().enumerate() {
                assert!(i == j || !b.starts_with(a), "{a} is a prefix of {b}");
            }
        }
    }

    #[test]
    fn algorithm_ids_reject_unassigned() {
        assert_eq!(AlgorithmId::from_id(1), Ok(AlgorithmId::Secp256k1Keccak));
        assert_eq!(AlgorithmId::Secp256k1Keccak.id(), 1);
        assert_eq!(
            AlgorithmId::from_id(0),
            Err(CryptoError::UnknownAlgorithm(0))
        );
        assert_eq!(
            AlgorithmId::from_id(7),
            Err(CryptoError::UnknownAlgorithm(7))
        );
        for id in [0xf000, u16::MAX] {
            assert_eq!(
                AlgorithmId::from_id(id),
                Err(CryptoError::UnknownAlgorithm(id))
            );
        }
    }

    /// Reserved PQ ids and unassigned ids are refused.
    #[test]
    fn reserved_pq_ids_are_refused_until_activation() {
        let mut seen = std::collections::BTreeSet::new();
        for (id, name) in AlgorithmId::RESERVED_PQ {
            assert!(seen.insert(id), "{name}: id {id} reserved twice");
            assert_ne!(id, AlgorithmId::Secp256k1Keccak.id());
            assert_eq!(
                AlgorithmId::from_id(id),
                Err(CryptoError::Reserved(id)),
                "{name}"
            );
        }
        for id in [0u16, 7, 0x0017, 0x0100, 0xEFFF] {
            assert_eq!(
                AlgorithmId::from_id(id),
                Err(CryptoError::UnknownAlgorithm(id))
            );
        }
    }

    /// The reserved names are part of the interface: a rename is a deliberate change.
    #[test]
    fn reserved_pq_registry_is_pinned() {
        assert_eq!(
            AlgorithmId::RESERVED_PQ,
            [
                (0x0002, "ML-DSA-65 (FIPS 204, category 3; pure ML-DSA over the preimage)"),
                (0x0003, "ML-DSA-87 (FIPS 204, category 5; pure ML-DSA over the preimage)"),
                (0x0004, "SLH-DSA-SHA2-128s (FIPS 205 section 11 SHA2 set, category 1)"),
                (
                    0x0006,
                    "leanXMSS-Keccak256-2L16 (stateful; EthLib c4474ed4, spec note 4af2cddd, leanVM 351f7ae4)",
                ),
                (0x0008, "ML-DSA-44 (FIPS 204, category 2; pure ML-DSA over the preimage)"),
                (
                    0x0009,
                    "Falcon-512 (NIST round 3, category 1; SHAKE256 hash-to-point, 666-byte padded signature)",
                ),
                (
                    0x000a,
                    "Falcon-1024 (NIST round 3, category 5; SHAKE256 hash-to-point, 1,280-byte padded signature)",
                ),
                (0x000b, "SLH-DSA-SHA2-128f (FIPS 205 section 11 SHA2 set, category 1)"),
                (0x000c, "SLH-DSA-SHA2-192s (FIPS 205 section 11 SHA2 set, category 3)"),
                (0x000d, "SLH-DSA-SHA2-192f (FIPS 205 section 11 SHA2 set, category 3)"),
                (0x000e, "SLH-DSA-SHA2-256s (FIPS 205 section 11 SHA2 set, category 5)"),
                (0x000f, "SLH-DSA-SHA2-256f (FIPS 205 section 11 SHA2 set, category 5)"),
                (0x0010, "SLH-DSA-SHAKE-128s (FIPS 205 section 11.1 SHAKE set, category 1)"),
                (0x0011, "SLH-DSA-SHAKE-128f (FIPS 205 section 11.1 SHAKE set, category 1)"),
                (0x0012, "SLH-DSA-SHAKE-192s (FIPS 205 section 11.1 SHAKE set, category 3)"),
                (0x0013, "SLH-DSA-SHAKE-192f (FIPS 205 section 11.1 SHAKE set, category 3)"),
                (0x0014, "SLH-DSA-SHAKE-256s (FIPS 205 section 11.1 SHAKE set, category 5)"),
                (0x0015, "SLH-DSA-SHAKE-256f (FIPS 205 section 11.1 SHAKE set, category 5)"),
                (
                    0x0016,
                    "leanXMSS-Keccak256-160 (stateful; h=32, w=4, T=160, 40-byte key, 2,264-byte signature)",
                ),
                (
                    0x0005,
                    "ML-KEM-768 (FIPS 203, category 3; key establishment, not a signature)",
                ),
            ]
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "libsecp256k1 is C, which miri cannot run")]
    fn malformed_signatures_fail_like_ecrecover() {
        let digest = B256::ZERO;
        for bytes in [vec![], vec![0u8; 64], vec![0u8; 65], vec![1u8; 66]] {
            let sig = Signature {
                algorithm: AlgorithmId::Secp256k1Keccak,
                bytes: bytes.clone().into(),
            };
            assert_eq!(
                Secp256k1Verifier.recover(Domain::VoteV2, &digest, &sig),
                Err(CryptoError::Recover(
                    ecrecover(&digest, &bytes).unwrap_err()
                ))
            );
        }
    }
}
