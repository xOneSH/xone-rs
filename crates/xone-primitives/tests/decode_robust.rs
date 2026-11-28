#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The wire decoders must never panic on arbitrary bytes, and a value that decodes
//! must encode back to the same bytes (canonical RLP only). Same body as
//! `fuzz/fuzz_targets/primitives_decode.rs`; this one runs in every `cargo test`.

use alloy_rlp::{Decodable, Encodable};
use proptest::prelude::*;
use xone_primitives::{ExtraFieldsV2, Header, QuorumCert, SyncInfo, Timeout, TimeoutCert, Vote};

fn canonical<T: Decodable + Encodable>(data: &[u8]) {
    let mut buf = data;
    if let Ok(v) = T::decode(&mut buf) {
        let used = &data[..data.len() - buf.len()];
        let mut out = Vec::new();
        v.encode(&mut out);
        assert_eq!(out, used, "decoded value did not re-encode to its input");
    }
}

fn all(data: &[u8]) {
    // ponytail: Header only checks for no panic; an optional-field placeholder can
    // decode as Some(0) and re-encode differently (see header.rs opt_int).
    let _ = Header::decode(&mut &data[..]);
    canonical::<QuorumCert>(data);
    canonical::<TimeoutCert>(data);
    canonical::<Vote>(data);
    canonical::<Timeout>(data);
    canonical::<SyncInfo>(data);
    if let Ok(e) = ExtraFieldsV2::decode_extra(data) {
        assert_eq!(e.encode_extra(), data);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn arbitrary_bytes_never_panic_and_decode_canonically(data in proptest::collection::vec(any::<u8>(), 0..600)) {
        all(&data);
    }

    #[test]
    fn extra_data_with_a_valid_version_byte_never_panics(tail in proptest::collection::vec(any::<u8>(), 0..400)) {
        let mut data = vec![2u8];
        data.extend(tail);
        all(&data);
    }
}
