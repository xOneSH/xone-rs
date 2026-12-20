#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! The PQ V2 extra cap starts at the hybrid row, not at genesis. Its own test process:
//! `activate` and `activate_from` set process-wide values, as the node does on start.

use alloy_primitives::{Bytes, B256};
use xone_primitives::{pq_limits, Header};
use xone_primitives::{BlockInfo, ExtraFieldsV2, ExtraV2Error, QuorumCert};

/// Hybrid ML-DSA-65 item: 65 B ECDSA plus 3,309 B.
const HYBRID_SIG: usize = 65 + 3309;
/// The classical V2 extra cap, 20 KiB.
const MAX_V2_EXTRA_SIZE: usize = 20 * 1024;
/// The hybrid row of this chain.
const ROW: u64 = 900;

/// A V2 extra with a QC of `n` distinct hybrid-size signatures.
fn extra(n: usize) -> Vec<u8> {
    let signatures = (0..n)
        .map(|i| {
            let mut b = vec![0u8; HYBRID_SIG];
            b[0] = u8::try_from(i).unwrap();
            Bytes::from(b)
        })
        .collect();
    ExtraFieldsV2 {
        round: 7,
        quorum_cert: QuorumCert {
            proposed_block_info: BlockInfo {
                hash: B256::repeat_byte(1),
                round: 6,
                number: ROW,
            },
            signatures,
            gap_number: 0,
        },
    }
    .encode_extra()
}

fn header(number: u64, extra: &[u8]) -> Header {
    Header {
        number,
        extra_data: Bytes::copy_from_slice(extra),
        ..Header::default()
    }
}

#[test]
fn the_pq_extra_cap_applies_from_the_hybrid_row() {
    pq_limits::activate(21);
    pq_limits::activate_from(ROW);
    let big = extra(7);
    assert!(big.len() > MAX_V2_EXTRA_SIZE, "{} B", big.len());
    let small = extra(1);
    assert!(small.len() <= MAX_V2_EXTRA_SIZE);

    // below the row: the classical 20 KiB cap, before any decode
    for n in [0, 1, ROW - 1] {
        assert_eq!(
            header(n, &big).extra_fields_v2().err(),
            Some(ExtraV2Error::TooLong(big.len())),
            "block {n}"
        );
        assert!(header(n, &small).extra_fields_v2().is_ok(), "block {n}");
        assert!(pq_limits::active_at(n).is_none(), "block {n}");
    }
    // from the row on: the PQ cap
    for n in [ROW, ROW + 1, u64::MAX] {
        let got = header(n, &big).extra_fields_v2().unwrap();
        assert_eq!(got.quorum_cert.signatures.len(), 7, "block {n}");
        assert!(header(n, &small).extra_fields_v2().is_ok(), "block {n}");
        assert_eq!(pq_limits::active_at(n), pq_limits::active(), "block {n}");
    }
    // the height-free decode keeps the PQ cap, as before
    assert!(ExtraFieldsV2::decode_extra(&big).is_ok());

    the_sentinel_rows_hold_no_header_or_every_header();
}

/// The two sentinel values of `activate_from` the node sets: 0 holds no header to the classical cap,
/// `u64::MAX` (a chain with no hybrid row) holds every header to it. Called by the test above,
/// not a test of its own: the limits are process-wide, so two tests would race.
fn the_sentinel_rows_hold_no_header_or_every_header() {
    pq_limits::activate(21);
    let big = extra(7);
    assert!(big.len() > MAX_V2_EXTRA_SIZE);

    pq_limits::activate_from(0);
    for n in [0, 1, ROW, u64::MAX] {
        assert!(
            header(n, &big).extra_fields_v2().is_ok(),
            "row 0, block {n}"
        );
        assert_eq!(
            pq_limits::active_at(n),
            pq_limits::active(),
            "row 0, block {n}"
        );
    }

    pq_limits::activate_from(u64::MAX);
    for n in [0, 1, ROW, u64::MAX - 1] {
        assert_eq!(
            header(n, &big).extra_fields_v2().err(),
            Some(ExtraV2Error::TooLong(big.len())),
            "row max, block {n}"
        );
        assert!(pq_limits::active_at(n).is_none(), "row max, block {n}");
    }
}
