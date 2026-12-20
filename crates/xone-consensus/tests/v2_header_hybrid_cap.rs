#![cfg(feature = "pq-devnet")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: vectors are trusted inputs and a panic is the failure signal"
)]
//! Devnet only, V-B7 at header level. Its own test process: it sets the process-wide PQ
//! size limits (`pq_limits::activate`) as the node does on a `pq_devnet` chain, so that a header
//! with a large hybrid QC decodes and reaches the verifier.

mod hybrid_common;
#[allow(dead_code)]
#[path = "../../../conformance/negative-gen/src/vector.rs"]
mod vector;

use alloy_primitives::Bytes;
use hybrid_common::{devnet, maps, set, vectors, Case, Sig};
use xone_chainspec::ForkBlock;
use xone_consensus::v2::hybrid::{BACKUP_BYTE_CAP, BYTE_CAP, HYBRID_SIG};
use xone_consensus::verify::HeaderError;
use xone_primitives::{pq_limits, pq_registry::epoch_index};

/// 108 invalid signatures that together hold one byte more than 108 hybrid signatures: inside the
/// node's decode limits for 108 signers, over the ML-DSA-65 cap and under the backup cap.
fn over_the_ml_cap() -> Vec<Bytes> {
    let n = BYTE_CAP / HYBRID_SIG;
    assert_eq!(n, 108);
    // distinct junk, so no duplicate is skipped; the last one is one byte long
    (0..n)
        .map(|i| {
            let mut b = vec![0u8; HYBRID_SIG + usize::from(i + 1 == n)];
            b[..8].copy_from_slice(&(i as u64).to_be_bytes());
            Bytes::from(b)
        })
        .collect()
}

/// A QC of 108 invalid signatures that together hold one byte more than 108 hybrid signatures:
/// inside the node's decode limits for 108 signers, over the hybrid byte cap. It is refused for its
/// size, so the cap is checked before any signature is recovered.
#[test]
fn v_b7_an_oversized_qc_is_refused_before_any_recovery() {
    pq_limits::activate(108);
    let limits = pq_limits::active().unwrap();
    let s = set();
    let v = vectors().remove(0);
    let spec = devnet(&v);
    let c = Case::new(v);
    let (vote, seal) = maps(&spec, &s);
    let junk = over_the_ml_cap();
    assert!(limits.cert_fits(&junk));
    let h = c.make(&spec, &[], &s.new, Sig::Hybrid, |e| {
        e.quorum_cert.signatures = junk;
    });
    assert_eq!(
        c.verify(&spec, &h, c.ctx(&s, Some(vote), Some(seal))),
        Err(HeaderError::QcSignatureBytes {
            bytes: BYTE_CAP + 1,
            cap: BYTE_CAP,
        })
    );
}

/// The header path takes the byte cap of the family of the parent's epoch, the epoch of the QC
/// signers (`Family::of_epoch` on the epoch-switch block of the parent), from the chain spec. The
/// same QC of 108 junk signatures, one byte over the ML-DSA-65 cap, is refused for its size when
/// the parent's epoch is an ML-DSA-65 epoch, and goes past the size check, to be refused later as
/// invalid, when the parent's epoch is a backup epoch. The switch row sits on the epoch window of
/// the parent, one epoch after it, and one block above the parent's epoch-switch block.
#[test]
fn v_b7_the_header_path_takes_the_cap_of_the_parents_epoch_family() {
    pq_limits::activate(108);
    let s = set();
    let v = vectors().remove(0);
    let mut spec = devnet(&v);
    let c = Case::new(v);
    let (vote, seal) = maps(&spec, &s);
    let h = c.make(&spec, &[], &s.new, Sig::Hybrid, |e| {
        e.quorum_cert.signatures = over_the_ml_cap();
    });
    let epoch = spec.xdpos.epoch;
    let parent_switch = c.ctx(&s, None, None).parent_epoch_switch;
    let window = epoch_index(parent_switch, epoch) * epoch;
    let verdict = |spec: &xone_chainspec::ChainSpec, parent_switch: u64| {
        let mut ctx = c.ctx(&s, Some(vote.clone()), Some(seal.clone()));
        ctx.parent_epoch_switch = parent_switch;
        c.verify(spec, &h, ctx)
    };
    let ml = Err(HeaderError::QcSignatureBytes {
        bytes: BYTE_CAP + 1,
        cap: BYTE_CAP,
    });
    const { assert!(BYTE_CAP < BACKUP_BYTE_CAP) };
    // no switch row: an ML-DSA-65 epoch
    assert_eq!(verdict(&spec, parent_switch), ml);
    // the row on the window of the parent's epoch: a backup epoch, so the QC passes the size check
    spec.pq_backup_switch_block = ForkBlock::At(window);
    assert_eq!(
        verdict(&spec, parent_switch),
        Err(HeaderError::QcSignatureUnrecoverable)
    );
    // the row one epoch later: the parent's epoch is still an ML-DSA-65 epoch
    spec.pq_backup_switch_block = ForkBlock::At(window + epoch);
    assert_eq!(verdict(&spec, parent_switch), ml);
    // the row on the window, and the parent's epoch-switch block one block below the window: the
    // epoch before the row
    spec.pq_backup_switch_block = ForkBlock::At(window);
    assert_eq!(verdict(&spec, window - 1), ml);
}
