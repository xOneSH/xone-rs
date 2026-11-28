//! Header, V2 extra data and the V2 consensus messages (QC, TC, vote, timeout, SyncInfo).
//! Nothing may panic; whatever decodes must encode back to the same bytes (canonical RLP
//! only). The same body runs on stable in `crates/xone-primitives/tests/decode_robust.rs`.
#![no_main]
use alloy_rlp::{Decodable, Encodable};
use libfuzzer_sys::fuzz_target;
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

fuzz_target!(|data: &[u8]| {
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
