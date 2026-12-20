//! The net, sync and block limits of PQ-sized certificates as a pure function of
//! (signature sizes, signers), moved from the PQ lab (`labs/pq/src/limits.rs` re-exports it).
//! Every number is arithmetic; no PQ library is involved.
//!
//! The classical row gives today's constants exactly: they are floors, so a scheme never gets a
//! limit below the value geth-XDC pins (`MAX_VOTE`, `MAX_TIMEOUT`, `MAX_SYNC_INFO`,
//! `MAX_V2_EXTRA_SIZE`, the 192-header fetch and the 8 MiB block cap). The encoding overheads are
//! estimates (`Overheads`). Rule and DoS reasoning: `docs/pq/qc-size-decision.md`, section
//! "Limits as a function of the scheme".
//!
//! Nothing reads these limits unless [`activate`] ran, which only a build with the default-off
//! `pq-devnet` feature can do, and the node does it only for a chain spec with `pq_devnet` set
//! (no named network sets it). Without that, [`active`] is `None` and every cap stays classical.

/// Today's pinned values (`crates/xone-net/src/eth/codes.rs`, `crates/xone-primitives/src/v2.rs`,
/// `crates/xone-node/src/services/chain.rs`, `crates/xone-consensus/src/verify/body.rs`).
pub const FLOOR_VOTE: usize = 1024;
pub const FLOOR_TIMEOUT: usize = 1024;
pub const FLOOR_SYNC_INFO: usize = 32 * 1024;
pub const FLOOR_V2_EXTRA: usize = 20 * 1024;
pub const MAX_HEADERS_FETCH: usize = 192;
pub const MAX_MESSAGE: usize = 10 * 1024 * 1024;
pub const MAX_BLOCK_SIZE: usize = 8_388_608;
/// Hashes remembered per peer (`bft_gossip.rs` `PER_PEER_KNOWN`), and the per-entry cost its
/// comment gives ("a peer costs about 100 KiB" for 1,024 hashes).
pub const PER_PEER_KNOWN: usize = 1024;
pub const KNOWN_ENTRY_BYTES: usize = 100;
/// "A round has at most 324 messages ... holds about three rounds" (`bft_gossip.rs`).
pub const ROUNDS_HELD: usize = 3;

const KIB: usize = 1024;

/// A certificate signature scheme, by the bytes one masternode signature takes on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigSizes {
    pub name: &'static str,
    /// Bytes of one signature item (hybrid: ECDSA half plus PQ half; classical: 65).
    pub sig_len: usize,
}

const ECDSA: usize = 65;
pub const CLASSICAL: SigSizes = SigSizes {
    name: "ECDSA (classical)",
    sig_len: ECDSA,
};
/// FIPS 204 Table 2: ML-DSA-65 signature 3,309 B.
pub const HYBRID_MLDSA65: SigSizes = SigSizes {
    name: "hybrid ML-DSA-65",
    sig_len: ECDSA + crate::pq_scheme::ML_DSA_65.signature,
};
/// FIPS 204 Table 2: ML-DSA-87 signature 4,627 B (the `ecdsa+mldsa87` policy pair).
pub const HYBRID_MLDSA87: SigSizes = SigSizes {
    name: "hybrid ML-DSA-87",
    sig_len: ECDSA + crate::pq_scheme::ML_DSA_87.signature,
};
/// FIPS 205 Table 2: SLH-DSA-128s signature 7,856 B.
pub const HYBRID_SLH128S: SigSizes = SigSizes {
    name: "hybrid SLH-DSA-128s",
    sig_len: ECDSA + crate::pq_scheme::SLH_DSA_SHA2_128S.signature,
};
/// One backup-family vote or timeout item after the kill switch (`pqBackupSwitchBlock`): ECDSA,
/// the revealed 32-byte SLH-DSA-SHA2-128s key and the 7,856-byte signature (FIPS 205 Table 2).
/// The consensus code checks the same bytes (`v2::hybrid::BACKUP_SIG` of xone-consensus).
pub const BACKUP_SLH128S: SigSizes = SigSizes {
    name: "backup SLH-DSA-128s",
    sig_len: ECDSA + 32 + crate::pq_scheme::SLH_DSA_SHA2_128S.signature,
};
pub const SCHEMES: [SigSizes; 3] = [CLASSICAL, HYBRID_MLDSA65, HYBRID_SLH128S];

/// Encoding estimates that do not depend on the scheme. The certificate layout is open, so these
/// are placeholders chosen to match the sizing of the issue (3,449 B hybrid ML-DSA-65 vote).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overheads {
    /// Vote or timeout bytes besides the signature item (block info, round, gap number, list headers).
    pub message: usize,
    /// QC or TC bytes besides its signature items (block info, gap number, list headers).
    pub cert: usize,
    /// Header bytes besides the QC: fixed fields plus an epoch-block validator list
    /// (conservative allowance, so a response count computed from it stays under the cap).
    pub header_fixed: usize,
    /// Bytes of a headers response besides the headers (message id, list header).
    pub response: usize,
}
pub const OVERHEADS: Overheads = Overheads {
    message: 75,
    cert: 100,
    header_fixed: 3 * KIB,
    response: KIB,
};

/// RLP bytes of a string of `len` bytes (not a single byte below 0x80).
pub const fn rlp_string(len: usize) -> usize {
    let head = if len <= 55 {
        1
    } else if len < 256 {
        2
    } else if len < 65_536 {
        3
    } else {
        4
    };
    head + len
}

const fn ceil_kib(n: usize) -> usize {
    n.div_ceil(KIB) * KIB
}

/// Every limit for one (scheme, signers) pair. `signers` is the most signatures one certificate
/// may carry: the masternode count (108) for every serving limit, or the quorum (73) for the
/// smallest valid certificate. A response may hold headers with up to 108 signatures, so
/// `headers_per_response` is safe to serve only from the 108 row; the 73 row is an estimate for
/// quorum-size headers and can exceed `MAX_MESSAGE` if used to serve larger ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// One signature item as RLP.
    pub sig_item: usize,
    /// Most signature items a QC or TC may carry before verification (count cap).
    pub cert_items: usize,
    /// Most bytes of one QC or TC before verification.
    pub cert_bytes: usize,
    pub vote: usize,
    pub timeout: usize,
    pub sync_info: usize,
    /// Encoded header with a QC of `signers` items.
    pub header_bytes: usize,
    /// Headers in one response: the 192 fetch, lowered so the response stays under `MAX_MESSAGE`.
    pub headers_per_response: usize,
    /// The block cap: unchanged (the QC stays in the header and counts against it).
    pub block_cap: usize,
    /// Bytes left for the rest of the block after the header.
    pub block_space_left: usize,
    /// `MAX_V2_EXTRA_SIZE` needed for a QC in `extra`.
    pub v2_extra: usize,
    /// Hash cache of one peer (hashes only: independent of the scheme).
    pub known_hash_bytes: usize,
    /// Worst case if a peer's cache kept whole votes: entries times the vote cap.
    pub peer_message_cache_bytes: usize,
    /// Votes and timeouts of `ROUNDS_HELD` rounds held in a pool.
    pub pool_bytes: usize,
}

pub fn limits(scheme: SigSizes, signers: usize, o: Overheads) -> Limits {
    let sig_item = rlp_string(scheme.sig_len);
    let cert_items = signers;
    let cert_bytes = signers * sig_item + o.cert;
    let message = sig_item + o.message;
    let vote = FLOOR_VOTE.max(ceil_kib(message));
    let timeout = FLOOR_TIMEOUT.max(ceil_kib(message));
    let sync_info = FLOOR_SYNC_INFO.max(ceil_kib(rlp_string(2 * cert_bytes)));
    // header: fixed fields, then `extra` = version byte, round, QC
    let extra = 1 + rlp_string(9 + cert_bytes);
    let header_bytes = o.header_fixed + rlp_string(extra);
    let fit = MAX_MESSAGE.saturating_sub(o.response) / header_bytes;
    Limits {
        sig_item,
        cert_items,
        cert_bytes,
        vote,
        timeout,
        sync_info,
        header_bytes,
        headers_per_response: MAX_HEADERS_FETCH.min(fit),
        block_cap: MAX_BLOCK_SIZE,
        block_space_left: MAX_BLOCK_SIZE.saturating_sub(header_bytes),
        v2_extra: FLOOR_V2_EXTRA.max(ceil_kib(extra)),
        known_hash_bytes: PER_PEER_KNOWN * KNOWN_ENTRY_BYTES,
        peer_message_cache_bytes: PER_PEER_KNOWN * vote,
        pool_bytes: ROUNDS_HELD * signers * (message + message),
    }
}

/// The quorum of `masternodes` (`count >= masternodes * 0.667`, as `qc::threshold`).
pub const fn quorum(masternodes: usize) -> usize {
    (masternodes * 667).div_ceil(1000)
}

/// Masternodes of the active PQ row (hybrid ML-DSA-65), 0 when off. Set once at start (feature
/// `pq-devnet` only); an atomic, not a lock, since the limits are arithmetic from it (R3 rule 2).
#[cfg(feature = "pq-devnet")]
static SIGNERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Bytes of one signature item of the active pair (feature `pq-devnet` only): hybrid ML-DSA-65
/// unless [`activate_with`] names another pair.
#[cfg(feature = "pq-devnet")]
static SIG_LEN: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(HYBRID_MLDSA65.sig_len);

/// Makes the hybrid ML-DSA-65 limits for `masternodes` signers the ones every cap reads
/// (`MAX_V2_EXTRA_SIZE`, the BFT message caps, the QC/TC counts). Call once at start, only for a
/// chain spec with `pq_devnet` set.
#[cfg(feature = "pq-devnet")]
pub fn activate(masternodes: usize) {
    activate_with(HYBRID_MLDSA65, masternodes);
}

/// [`activate`] for the item `scheme` of the chain: the hybrid pair of its policy row
/// ([`HYBRID_MLDSA65`] or [`HYBRID_MLDSA87`]), or [`BACKUP_SLH128S`] on a chain that schedules
/// `pqBackupSwitchBlock`.
#[cfg(feature = "pq-devnet")]
pub fn activate_with(scheme: SigSizes, masternodes: usize) {
    SIG_LEN.store(scheme.sig_len, std::sync::atomic::Ordering::Relaxed);
    SIGNERS.store(masternodes, std::sync::atomic::Ordering::Relaxed);
}

/// The PQ limits in force: `None` before [`activate`].
#[cfg(feature = "pq-devnet")]
pub fn active() -> Option<Limits> {
    match SIGNERS.load(std::sync::atomic::Ordering::Relaxed) {
        0 => None,
        n => Some(limits(
            SigSizes {
                name: "hybrid (active pair)",
                sig_len: SIG_LEN.load(std::sync::atomic::Ordering::Relaxed),
            },
            n,
            OVERHEADS,
        )),
    }
}

/// First block whose header extra is held to the PQ limits (feature `pq-devnet` only), 0 by
/// default: from genesis. A header below it keeps the classical 20 KiB V2 extra cap.
#[cfg(feature = "pq-devnet")]
static FROM_BLOCK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Holds a header below `block` (the chain's `pqConsensusBlock` row) to the classical limits
/// in [`active_at`]. Call once at start, with [`activate`].
#[cfg(feature = "pq-devnet")]
pub fn activate_from(block: u64) {
    FROM_BLOCK.store(block, std::sync::atomic::Ordering::Relaxed);
}

/// The limits in force for the header of block `number`: `None` below the block set by
/// `activate_from` (feature `pq-devnet`), else [`active`].
pub fn active_at(number: u64) -> Option<Limits> {
    #[cfg(feature = "pq-devnet")]
    if number < FROM_BLOCK.load(std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    #[cfg(not(feature = "pq-devnet"))]
    let _ = number;
    active()
}

/// Signature item bytes and signers of the active signature profile (feature `pq-profiles-lab`
/// only), 0 when off. Two atomics set once at start, read only through [`active`].
#[cfg(feature = "pq-profiles-lab")]
static PROFILE_SIG_LEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature = "pq-profiles-lab")]
static PROFILE_SIGNERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Makes the limits of a chain with a signature profile row the ones every cap reads: one item is
/// `sig_len` bytes (the ECDSA half plus the pair's post-quantum half) and a certificate holds at
/// most `signers` items. Call once at start, only for a chain spec that carries the profile row.
/// Not the ML-DSA-only [`activate`]: the size comes from the profile's pair.
#[cfg(feature = "pq-profiles-lab")]
pub fn activate_profile(sig_len: usize, signers: usize) {
    PROFILE_SIG_LEN.store(sig_len, std::sync::atomic::Ordering::Relaxed);
    PROFILE_SIGNERS.store(signers, std::sync::atomic::Ordering::Relaxed);
}

/// The profile limits in force: `None` before [`activate_profile`].
#[cfg(all(feature = "pq-profiles-lab", not(feature = "pq-devnet")))]
pub fn active() -> Option<Limits> {
    let (len, n) = (
        PROFILE_SIG_LEN.load(std::sync::atomic::Ordering::Relaxed),
        PROFILE_SIGNERS.load(std::sync::atomic::Ordering::Relaxed),
    );
    (len != 0 && n != 0).then(|| {
        limits(
            SigSizes {
                name: "profile",
                sig_len: len,
            },
            n,
            OVERHEADS,
        )
    })
}

/// The PQ limits in force: always `None` without a PQ feature.
#[cfg(not(any(feature = "pq-devnet", feature = "pq-profiles-lab")))]
pub fn active() -> Option<Limits> {
    None
}

impl Limits {
    /// A QC or TC signature list fits: at most `cert_items` items and `cert_bytes` signature
    /// bytes. Checked at decode, before any signature is looked at.
    pub fn cert_fits<T: AsRef<[u8]>>(&self, sigs: &[T]) -> bool {
        sigs.len() <= self.cert_items
            && sigs.iter().map(|s| s.as_ref().len()).sum::<usize>() <= self.cert_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::MAX_V2_EXTRA_SIZE;
    use crate::{BlockInfo, ExtraFieldsV2, ExtraV2Error, QuorumCert};
    use alloy_primitives::Bytes;

    fn extra(signers: usize, sig_len: usize) -> Vec<u8> {
        ExtraFieldsV2 {
            round: u64::MAX,
            quorum_cert: QuorumCert {
                proposed_block_info: BlockInfo {
                    hash: [7; 32].into(),
                    round: u64::MAX,
                    number: u64::MAX,
                },
                signatures: vec![Bytes::from(vec![1; sig_len]); signers],
                gap_number: u64::MAX,
            },
        }
        .encode_extra()
    }

    /// A 108-signer hybrid QC in `extra` decodes under the hybrid limits and is refused by
    /// today's classical cap; a 109th signature, or one over the byte cap, is refused at decode.
    #[test]
    fn hybrid_qc_in_extra_fits_only_the_active_limits() {
        let l = limits(HYBRID_MLDSA65, 108, OVERHEADS);
        let full = extra(108, HYBRID_MLDSA65.sig_len);
        assert!(full.len() <= l.v2_extra);
        assert!(ExtraFieldsV2::decode_extra_with(&full, Some(&l)).is_ok());
        assert_eq!(
            ExtraFieldsV2::decode_extra_with(&full, None),
            Err(ExtraV2Error::TooLong(full.len()))
        );
        // a 109th hybrid signature is over the size cap; 109 small ones are over the count cap
        let long = extra(109, HYBRID_MLDSA65.sig_len);
        assert_eq!(
            ExtraFieldsV2::decode_extra_with(&long, Some(&l)),
            Err(ExtraV2Error::TooLong(long.len()))
        );
        assert_eq!(
            ExtraFieldsV2::decode_extra_with(&extra(109, CLASSICAL.sig_len), Some(&l)),
            Err(ExtraV2Error::CertTooLarge(109))
        );
        // two items inside the size cap, but more signature bytes than the byte cap
        let fat = extra(2, l.cert_bytes / 2 + 100);
        assert!(fat.len() <= l.v2_extra);
        assert_eq!(
            ExtraFieldsV2::decode_extra_with(&fat, Some(&l)),
            Err(ExtraV2Error::CertTooLarge(2))
        );
    }

    /// Under the limits of a small hybrid set (7 masternodes, the QNet set with a 7th
    /// node), the V2 extra cap is 200 KiB: 204,800 B decodes, 204,801 B is refused before the
    /// QC is decoded. A QC of 7 hybrid signatures (over the classical 20 KiB) and one of 60 fit;
    /// 61 do not. Without limits the cap stays 20 KiB.
    #[test]
    fn small_hybrid_set_has_the_200_kib_extra_cap() {
        use crate::v2::MIN_PQ_V2_EXTRA_SIZE;
        assert_eq!(MIN_PQ_V2_EXTRA_SIZE, 204_800);
        let l = limits(HYBRID_MLDSA65, 7, OVERHEADS);
        assert!(l.v2_extra < MIN_PQ_V2_EXTRA_SIZE);
        let long = |n: usize| [&[2u8][..], &vec![0u8; n - 1]].concat();
        assert_ne!(
            ExtraFieldsV2::decode_extra_with(&long(MIN_PQ_V2_EXTRA_SIZE), Some(&l)),
            Err(ExtraV2Error::TooLong(MIN_PQ_V2_EXTRA_SIZE))
        );
        assert_eq!(
            ExtraFieldsV2::decode_extra_with(&long(MIN_PQ_V2_EXTRA_SIZE + 1), Some(&l)),
            Err(ExtraV2Error::TooLong(MIN_PQ_V2_EXTRA_SIZE + 1))
        );
        assert_eq!(
            ExtraFieldsV2::decode_extra_with(&long(MAX_V2_EXTRA_SIZE + 1), None),
            Err(ExtraV2Error::TooLong(MAX_V2_EXTRA_SIZE + 1))
        );
        let seven = extra(7, HYBRID_MLDSA65.sig_len);
        assert!(seven.len() > MAX_V2_EXTRA_SIZE);
        assert!(ExtraFieldsV2::decode_extra_with(&seven, Some(&l)).is_ok());
        assert_eq!(
            ExtraFieldsV2::decode_extra_with(&seven, None),
            Err(ExtraV2Error::TooLong(seven.len()))
        );
        let l60 = limits(HYBRID_MLDSA65, 60, OVERHEADS);
        let sixty = extra(60, HYBRID_MLDSA65.sig_len);
        assert!(sixty.len() <= MIN_PQ_V2_EXTRA_SIZE);
        let sixty_one = extra(61, HYBRID_MLDSA65.sig_len);
        assert!(sixty_one.len() > MIN_PQ_V2_EXTRA_SIZE);
        assert!(ExtraFieldsV2::decode_extra_with(&sixty, Some(&l60)).is_ok());
    }

    /// A 108-signer hybrid ML-DSA-87 QC (4,692-byte items) decodes under the ML-DSA-87
    /// limits and is refused by the ML-DSA-65 ones; a 109th item is refused under its own.
    #[test]
    fn hybrid_mldsa87_qc_fits_only_its_own_limits() {
        assert_eq!(HYBRID_MLDSA87.sig_len, 4_692);
        let l87 = limits(HYBRID_MLDSA87, 108, OVERHEADS);
        let l65 = limits(HYBRID_MLDSA65, 108, OVERHEADS);
        let full = extra(108, HYBRID_MLDSA87.sig_len);
        assert!(full.len() <= l87.v2_extra);
        assert!(ExtraFieldsV2::decode_extra_with(&full, Some(&l87)).is_ok());
        assert!(ExtraFieldsV2::decode_extra_with(&full, Some(&l65)).is_err());
        let long = extra(109, HYBRID_MLDSA87.sig_len);
        assert!(ExtraFieldsV2::decode_extra_with(&long, Some(&l87)).is_err());
        assert!(l87.header_bytes < l87.block_cap);
    }

    /// The classical row is today's constants, and nothing is active in a test build.
    #[test]
    fn classical_row_is_byte_identical() {
        let c = limits(CLASSICAL, 108, OVERHEADS);
        assert_eq!((c.vote, c.timeout, c.sync_info), (1024, 1024, 32 * 1024));
        assert_eq!(c.v2_extra, MAX_V2_EXTRA_SIZE);
        assert_eq!(c.headers_per_response, 192);
        assert!(active().is_none());
    }
}
