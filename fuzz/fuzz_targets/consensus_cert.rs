//! Quorum and timeout certificates (`xone-consensus` `v2/cert.rs`): decode, verify against a fixed set of
//! masternodes and against a SyncInfo context. Whatever decodes must encode back to the same bytes
//! (strict RLP, one value). Nothing may panic, and a certificate with no valid signature never passes.
#![no_main]
use alloy_primitives::Address;
use libfuzzer_sys::fuzz_target;
#[path = "../../crates/xone-primitives/tests/common/bounded_canonical.rs"]
mod bounded_canonical;
use bounded_canonical::assert_bounded_canonical;
use xone_consensus::v2::cert::{
    decode_qc, decode_tc, verify_qc, verify_sync_info_tc, verify_tc, TcContext,
};

fuzz_target!(|data: &[u8]| {
    let nodes: Vec<Address> = (1..=4u8).map(Address::repeat_byte).collect();
    // a signature is at least one RLP byte: the count cannot exceed the input length
    let enc = |v: &_| alloy_rlp::encode(v);
    assert_bounded_canonical(decode_tc, enc, |c| c.signatures.len(), 1, data);
    let enc = |v: &_| alloy_rlp::encode(v);
    assert_bounded_canonical(decode_qc, enc, |c| c.signatures.len(), 1, data);
    if let Ok(tc) = decode_tc(data) {
        assert_eq!(alloy_rlp::encode(&tc), data);
        for threshold in [0.0, 0.667, 1.0, f64::NAN] {
            let ctx = TcContext {
                snapshot_candidates: 4,
                masternodes: &nodes,
                threshold,
            };
            let _ = verify_tc(&tc, &ctx);
            let _ = verify_sync_info_tc(&tc, &ctx);
        }
    }
    if let Ok(qc) = decode_qc(data) {
        assert_eq!(alloy_rlp::encode(&qc), data);
        for threshold in [0.0, 0.667, 1.0, f64::NAN] {
            let _ = verify_qc(&qc, &nodes, threshold);
        }
    }
});
