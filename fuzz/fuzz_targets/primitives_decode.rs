//! Header, V2 extra data and the V2 consensus messages (QC, TC, vote, timeout, SyncInfo).
//! Nothing may panic; whatever decodes must encode back to the same bytes (canonical RLP
//! only). The same body runs on stable in `crates/xone-primitives/tests/decode_robust.rs`.
#![no_main]
use alloy_rlp::{Decodable, Encodable};
use libfuzzer_sys::fuzz_target;
#[path = "../../crates/xone-primitives/tests/common/bounded_canonical.rs"]
mod bounded_canonical;
use bounded_canonical::assert_bounded_canonical;
use xone_primitives::{ExtraFieldsV2, Header, QuorumCert, SyncInfo, Timeout, TimeoutCert, Vote};

fn canonical<T: Decodable + Encodable>(data: &[u8]) {
    let mut buf = data;
    if let Ok(v) = T::decode(&mut buf) {
        let used = &data[..data.len() - buf.len()];
        let mut out = Vec::new();
        v.encode(&mut out);
        assert_eq!(out, used);
    }
}

/// Whole-input decode: trailing bytes are an error, so the helper sees one value per input.
fn whole<T: Decodable>(b: &[u8]) -> alloy_rlp::Result<T> {
    let mut s = b;
    let v = T::decode(&mut s)?;
    if s.is_empty() {
        Ok(v)
    } else {
        Err(alloy_rlp::Error::UnexpectedLength)
    }
}

fn enc<T: Encodable>(v: &T) -> Vec<u8> {
    let mut o = Vec::new();
    v.encode(&mut o);
    o
}

fuzz_target!(|data: &[u8]| {
    // a signature is at least its 1-byte RLP header
    assert_bounded_canonical(whole::<QuorumCert>, enc, |c| c.signatures.len(), 1, data);
    assert_bounded_canonical(whole::<TimeoutCert>, enc, |c| c.signatures.len(), 1, data);
    let _ = Header::decode(&mut &data[..]);
    canonical::<QuorumCert>(data);
    canonical::<TimeoutCert>(data);
    canonical::<Vote>(data);
    canonical::<Timeout>(data);
    canonical::<SyncInfo>(data);
    if let Ok(e) = ExtraFieldsV2::decode_extra(data) {
        assert_eq!(e.encode_extra(), data);
    }
});
