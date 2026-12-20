//! Lab PQ groundwork: the strict `HybridSignature` decode. data[0] picks one of the reserved PQ ids of the scheme table.
//! data[0] bit 7 set: the rest is decoded as is for that id. Otherwise the rest is (u16 offset,
//! xor byte) triples applied to a valid encoding for that id. Nothing may panic, and whatever
//! decodes must encode back to the same bytes at the exact hybrid length. The same body runs on
//! stable in `crates/xone-primitives/tests/pq_hybrid.rs`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_primitives::pq_scheme::SCHEMES;
use xone_primitives::{hybrid_signature_len, pq_sizes, HybridSignature, CLASSICAL_SIG};

/// Every reserved scheme id, from the scheme table.
const PQ_IDS: [u16; SCHEMES.len()] = {
    let mut ids = [0; SCHEMES.len()];
    let mut i = 0;
    while i < ids.len() {
        ids[i] = SCHEMES[i].id;
        i += 1;
    }
    ids
};

fn valid(id: u16) -> Vec<u8> {
    let len = pq_sizes(id).map_or(0, |s| s.signature);
    let mut out = vec![0x11; CLASSICAL_SIG];
    out.extend(std::iter::repeat_n(0x22, len));
    out
}

fn check(id: u16, input: &[u8]) {
    if let Ok(s) = HybridSignature::decode(id, input) {
        assert_eq!(s.pq_algorithm, id);
        assert_eq!(s.encode().as_deref(), Ok(input));
        assert_eq!(hybrid_signature_len(id), Some(input.len()));
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let id = PQ_IDS[usize::from(first) % PQ_IDS.len()];
    if first & 0x80 != 0 {
        check(id, rest);
        return;
    }
    let mut enc = valid(id);
    for t in rest.as_chunks::<3>().0 {
        let at = usize::from(u16::from_be_bytes([t[0], t[1]])) % enc.len();
        enc[at] ^= t[2];
    }
    check(id, &enc);
});
