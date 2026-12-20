//! `warm_seal` runs on headers that are not verified yet, so it recovers no more QC
//! signatures than `verify_qc`'s first batch (cpus * 4, at most `MAX_QC_WARM`), which `verify_qc` recovers anyway before it
//! refuses a QC of non-masternode signers. A separate binary: the cache counters are process-wide.
#![allow(clippy::unwrap_used, clippy::expect_used)] // tests: failure is a panic

use alloy_primitives::{keccak256, Bytes, B256};
use k256::ecdsa::SigningKey;
use xone_consensus::v2::cert;
use xone_node::services::senders::{Senders, MAX_QC_WARM};
use xone_primitives::{signer_cache, BlockInfo, ExtraFieldsV2, Header, QuorumCert};

fn sign(key: &SigningKey, digest: &B256) -> Bytes {
    let (sig, rec) = key.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let mut raw = sig.to_bytes().to_vec();
    raw.push(rec.to_byte());
    raw.into()
}

/// A header whose QC holds 246 recoverable signatures of keys outside any masternode set, over
/// a digest unique to `round` (so each call misses the cache).
fn header(round: u64) -> Header {
    let mut qc = QuorumCert {
        proposed_block_info: BlockInfo {
            hash: B256::repeat_byte(8),
            round,
            number: 19,
        },
        signatures: vec![],
        gap_number: 0,
    };
    let d = cert::qc_digest(&qc);
    qc.signatures = (10u8..=255)
        .map(|i| {
            sign(
                &SigningKey::from_slice(keccak256([i]).as_slice()).unwrap(),
                &d,
            )
        })
        .collect();
    let extra = ExtraFieldsV2 {
        round: round + 1,
        quorum_cert: qc,
    };
    Header {
        number: 20,
        extra_data: extra.encode_extra().into(),
        ..Header::default()
    }
}

fn warmed(pool: &Senders, round: u64) -> usize {
    let (r0, _) = signer_cache::stats();
    pool.warm_seal(header(round), Some(false));
    (signer_cache::stats().0 - r0) as usize
}

#[test]
fn warm_seal_recovers_no_more_qc_signatures_than_verify_qc_first_batch() {
    let pool = Senders::with_threads(51, 0);
    // pinned core counts, so the bound holds on any host (the override is process-wide, and this
    // binary has one test)
    xone_primitives::cpus::set_cpus(2);
    let small = warmed(&pool, 5);
    assert!(
        small > 0 && small <= 2 * cert::BATCH_PER_WORKER,
        "2 cores: warmed {small} QC signatures, verify_qc stops after {}",
        2 * cert::BATCH_PER_WORKER
    );
    // 128 cores: the first batch would be 512, the fixed ceiling holds it at MAX_QC_WARM
    xone_primitives::cpus::set_cpus(128);
    let large = warmed(&pool, 7);
    assert!(
        large <= MAX_QC_WARM,
        "128 cores: warmed {large} QC signatures, ceiling {MAX_QC_WARM}"
    );
}
