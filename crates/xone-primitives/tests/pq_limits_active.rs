#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used)] // test code: a panic is the failure report
//! `active` gives the limits of the item that `activate_with` set, so an ML-DSA-87 chain serves
//! and accepts ML-DSA-87 certificates. Its own test process: `activate_with` sets process-wide
//! values, as the node does on start.

use xone_primitives::pq_limits::{
    activate_with, active, limits, HYBRID_MLDSA65, HYBRID_MLDSA87, OVERHEADS,
};

/// Before activation there are no PQ limits. After `activate_with(HYBRID_MLDSA87, 4)` they are the
/// ML-DSA-87 limits of four signers: a QC of four ML-DSA-87 items fits them and not the ML-DSA-65
/// limits of the same count.
#[test]
fn active_limits_are_those_of_the_activated_item() {
    assert_eq!(active(), None);
    activate_with(HYBRID_MLDSA87, 4);
    let l = active().unwrap();
    assert_eq!(l, limits(HYBRID_MLDSA87, 4, OVERHEADS));
    let qc = vec![vec![0u8; HYBRID_MLDSA87.sig_len]; 4];
    assert!(l.cert_fits(&qc));
    assert!(!limits(HYBRID_MLDSA65, 4, OVERHEADS).cert_fits(&qc));
}
