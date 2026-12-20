#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! P6: the V2 certificate decoders are bounded and canonical for structured input
//! (a signature count around and above what the bytes can hold, then byte corruption).

mod common {
    pub mod bounded_canonical;
}
use alloy_primitives::{Bytes, B256};
use alloy_rlp::{Decodable, Encodable};
use common::bounded_canonical::assert_bounded_canonical;
use proptest::prelude::*;
use xone_primitives::{BlockInfo, QuorumCert, TimeoutCert};

fn sigs(n: usize, len: usize) -> Vec<Bytes> {
    vec![Bytes::from(vec![7u8; len]); n]
}

fn corrupt(mut b: Vec<u8>, at: usize, x: u8, cut: usize) -> Vec<u8> {
    if !b.is_empty() {
        let i = at % b.len();
        b[i] ^= x;
    }
    b.truncate(b.len().saturating_sub(cut));
    b
}

fn dec<T: Decodable>(b: &[u8]) -> Result<T, alloy_rlp::Error> {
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

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn certificates_are_bounded_and_canonical(
        n in prop_oneof![0..=8usize, 100..=400usize],
        len in prop_oneof![Just(0usize), Just(1), Just(65)],
        at in any::<usize>(), x in any::<u8>(), cut in 0..4usize, damage in any::<bool>(),
    ) {
        let qc = QuorumCert {
            proposed_block_info: BlockInfo { hash: B256::repeat_byte(1), round: 3, number: 4 },
            signatures: sigs(n, len),
            gap_number: 0,
        };
        let tc = TimeoutCert { round: 3, signatures: sigs(n, len), gap_number: 0 };
        let (qb, tb) = (enc(&qc), enc(&tc));
        let (qb, tb) = if damage { (corrupt(qb, at, x, cut), corrupt(tb, at, x, cut)) } else { (qb, tb) };
        // a signature is at least its 1-byte RLP header
        assert_bounded_canonical(dec::<QuorumCert>, enc, |c| c.signatures.len(), 1, &qb);
        assert_bounded_canonical(dec::<TimeoutCert>, enc, |c| c.signatures.len(), 1, &tb);
    }
}
