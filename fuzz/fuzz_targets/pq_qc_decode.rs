//! Devnet hybrid QC/TC (`xone-consensus` feature `pq-devnet`, `v2/hybrid.rs`): decode a
//! certificate, verify it under a chain spec that sets `pq_devnet`. Nothing may panic; a certificate
//! over the V-B7 byte cap is refused with the cap error before any signature is verified; with no
//! registered key and no signer in the set, only a certificate with no signature can pass.
#![no_main]
use alloy_primitives::{Address, Bytes};
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;
use xone_chainspec::Network;
use xone_consensus::v2::cert::{decode_qc, decode_tc, TcContext};
use xone_consensus::v2::hybrid::{verify_qc, verify_tc, Family};
use xone_consensus::v2::Error;

fn over(family: Family, sigs: &[Bytes]) -> bool {
    sigs.iter().map(|s| s.len()).sum::<usize>() > family.byte_cap()
}

fuzz_target!(|data: &[u8]| {
    let mut spec = Network::Devnet.spec();
    spec.set_pq_devnet(true);
    let keys = BTreeMap::new();
    let nodes: Vec<Address> = (1..=4u8).map(Address::repeat_byte).collect();
    // each family has its own byte cap; both must refuse an over-cap certificate without a panic
    for family in [Family::MlDsa, Family::Backup] {
        if let Ok(qc) = decode_qc(data) {
            for threshold in [0.0, 0.667, 1.0] {
                let r = verify_qc(&spec, family, &keys, &qc, &nodes, threshold);
                if over(family, &qc.signatures) {
                    assert!(matches!(r, Err(Error::SignatureBytes { .. })));
                }
                assert!(r.is_err() || qc.signatures.is_empty());
            }
        }
        if let Ok(tc) = decode_tc(data) {
            let ctx = TcContext {
                snapshot_candidates: 4,
                masternodes: &nodes,
                threshold: 0.667,
            };
            let r = verify_tc(&spec, family, &keys, &tc, &ctx);
            if over(family, &tc.signatures) {
                assert!(matches!(r, Err(Error::SignatureBytes { .. })));
            }
            assert!(r.is_err() || tc.signatures.is_empty());
        }
    }
});
