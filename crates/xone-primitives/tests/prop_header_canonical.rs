#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! P6: the header decoders are bounded and canonical for structured input.
//!
//! Headers are generated in all three layouts (XDC, Ethereum, XDC-Subnet) with any prefix of
//! the optional trailing fields, encoded, then optionally damaged: a flipped or cut byte, or a
//! structural edit of one field (drop, duplicate, swap, empty string, zero byte, empty list). Whatever decodes must
//! re-encode to the same bytes; a subnet address list never yields more addresses than its
//! bytes can hold; a header list never yields more headers than its bytes can hold.

mod common {
    pub mod bounded_canonical;
}
use alloy_primitives::{Address, Bloom, Bytes, B256, B64, U256};
use alloy_rlp::Encodable;
use common::bounded_canonical::assert_bounded_canonical;
use proptest::prelude::*;
use xone_primitives::{BlockNonce, Header, HeaderLayout};

/// The smallest encoded header: a list header plus 15 standard fields, each at least
/// one byte (the 256-byte bloom alone is longer).
const MIN_HEADER: usize = 16;

fn enc<T: Encodable>(v: &T) -> Vec<u8> {
    let mut o = Vec::new();
    v.encode(&mut o);
    o
}

fn dec_header(b: &[u8], subnet: bool) -> Result<Header, alloy_rlp::Error> {
    let mut s = b;
    let h = Header::decode_spec(&mut s, subnet)?;
    if s.is_empty() {
        Ok(h)
    } else {
        Err(alloy_rlp::Error::UnexpectedLength)
    }
}

fn dec_list(b: &[u8], subnet: bool) -> Result<Vec<Header>, alloy_rlp::Error> {
    let mut s = b;
    let v = Header::decode_list_spec(&mut s, subnet)?;
    if s.is_empty() {
        Ok(v)
    } else {
        Err(alloy_rlp::Error::UnexpectedLength)
    }
}

fn corrupt(mut b: Vec<u8>, at: usize, x: u8, cut: usize) -> Vec<u8> {
    if !b.is_empty() {
        let i = at % b.len();
        b[i] ^= x;
    }
    b.truncate(b.len().saturating_sub(cut));
    b
}

/// The raw top-level items of an RLP list (each with its own RLP header).
fn items(b: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut s = b;
    let h = alloy_rlp::Header::decode(&mut s).ok()?;
    if !h.list || s.len() != h.payload_length {
        return None;
    }
    let mut out = Vec::new();
    while !s.is_empty() {
        let before = s;
        let ih = alloy_rlp::Header::decode(&mut s).ok()?;
        if s.len() < ih.payload_length {
            return None;
        }
        s = &s[ih.payload_length..];
        out.push(before[..before.len() - s.len()].to_vec());
    }
    Some(out)
}

fn wrap(items: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = items.concat();
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(&payload);
    out
}

/// A structural edit that keeps the outer list well formed: drop, duplicate or swap a
/// field, or put an empty string, a zero byte or an empty list in its place.
fn reshape(b: Vec<u8>, op: u8, i: usize, j: usize) -> Vec<u8> {
    let Some(mut it) = items(&b) else { return b };
    if it.is_empty() {
        return b;
    }
    let (i, j) = (i % it.len(), j % it.len());
    match op % 6 {
        0 => {
            it.remove(i);
        }
        1 => {
            let v = it[i].clone();
            it.insert(i, v);
        }
        2 => it.swap(i, j),
        3 => it[i] = vec![0x80],
        4 => it[i] = vec![0x00],
        _ => it[i] = vec![0xc0],
    }
    wrap(&it)
}

fn addrs(n: usize, seed: u8) -> Bytes {
    Bytes::from(
        (0..n)
            .flat_map(|i| Address::repeat_byte(seed.wrapping_add(i.to_le_bytes()[0])).into_array())
            .collect::<Vec<u8>>(),
    )
}

#[derive(Debug, Clone)]
struct Shape {
    layout: u8,
    optional: usize,
    number: u64,
    gas: u64,
    base_fee: u128,
    extra: usize,
    validators: usize,
    penalties: usize,
    seed: u8,
}

fn shape() -> impl Strategy<Value = Shape> {
    (
        0u8..3,
        0usize..=9,
        any::<u64>(),
        any::<u64>(),
        any::<u128>(),
        prop_oneof![Just(0usize), Just(32), Just(97), 0usize..200],
        prop_oneof![0usize..4, 100usize..=300],
        0usize..4,
        any::<u8>(),
    )
        .prop_map(
            |(layout, optional, number, gas, base_fee, extra, validators, penalties, seed)| Shape {
                layout,
                optional,
                number,
                gas,
                base_fee,
                extra,
                validators,
                penalties,
                seed,
            },
        )
}

fn header(s: &Shape) -> Header {
    let subnet = s.layout == 2;
    let ethereum = s.layout == 1;
    let b = |k: u8| B256::repeat_byte(s.seed ^ k);
    let mut h = Header {
        parent_hash: b(1),
        uncle_hash: b(2),
        coinbase: Address::repeat_byte(s.seed),
        state_root: b(3),
        tx_root: b(4),
        receipt_root: b(5),
        bloom: Bloom::repeat_byte(s.seed),
        difficulty: U256::from(s.number),
        number: s.number,
        gas_limit: s.gas,
        gas_used: s.gas / 2,
        timestamp: s.number ^ s.gas,
        extra_data: Bytes::from(vec![s.seed; s.extra]),
        mix_digest: b(6),
        nonce: BlockNonce(B64::repeat_byte(s.seed)),
        layout: if subnet {
            HeaderLayout::XdcSubnet
        } else if ethereum {
            HeaderLayout::Ethereum
        } else {
            HeaderLayout::Xdc
        },
        ..Default::default()
    };
    if subnet {
        h.validator = Bytes::from(vec![s.seed; 65]);
        h.validators = addrs(s.validators, s.seed);
        h.next_validators = addrs(s.validators / 2, s.seed ^ 0x55);
        h.penalties = addrs(s.penalties, s.seed ^ 0xaa);
        return h;
    }
    if !ethereum {
        h.validators = addrs(s.validators, s.seed);
        h.validator = Bytes::from(vec![s.seed; 65]);
        h.penalties = addrs(s.penalties, s.seed ^ 0xaa);
    }
    // the optional trailing fields are always a prefix: none is set after an unset one
    let n = s.optional;
    h.base_fee = (n > 0).then(|| U256::from(s.base_fee).max(U256::from(1)));
    h.withdrawals_hash = (n > 1).then(|| b(7));
    h.blob_gas_used = (n > 2).then_some(s.gas | 1);
    h.excess_blob_gas = (n > 3).then_some(s.number | 1);
    h.parent_beacon_root = (n > 4).then(|| b(8));
    h.requests_hash = (n > 5).then(|| b(9));
    h.block_access_list_hash = (n > 6).then(|| b(10));
    h.slot_number = (n > 7).then_some(s.number | 1);
    h
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    /// One header: an undamaged encoding decodes in its own layout and is canonical; a damaged
    /// one errors or is canonical. A subnet header never holds more addresses than its bytes.
    #[test]
    fn headers_are_bounded_and_canonical(
        s in shape(),
        at in any::<usize>(), x in 1u8..=255, cut in 0usize..4, damage in 0u8..3,
        op in any::<u8>(), i in any::<usize>(), j in any::<usize>(),
    ) {
        let h = header(&s);
        let subnet = s.layout == 2;
        let bytes = enc(&h);
        let bytes = match damage {
            0 => {
                let back = dec_header(&bytes, subnet);
                prop_assert!(back.is_ok(), "own encoding refused: {:?} ({:?})", back, s);
                prop_assert_eq!(enc(&back.unwrap()), bytes.clone());
                bytes
            }
            1 => corrupt(bytes, at, x, cut),
            _ => reshape(bytes, op, i, j),
        };
        // items: one header, plus every packed address it carries (21 encoded bytes each)
        assert_bounded_canonical(
            |b| dec_header(b, subnet),
            enc,
            |h: &Header| {
                1 + (h.validators.len() + h.next_validators.len() + h.penalties.len()) / 20
            },
            21,
            &bytes,
        );
    }

    /// A list of headers never decodes more headers than its bytes can hold and re-encodes to
    /// the same bytes.
    #[test]
    fn header_lists_are_bounded_and_canonical(
        shapes in proptest::collection::vec(shape(), 0..6),
        subnet in any::<bool>(),
        at in any::<usize>(), x in 1u8..=255, cut in 0usize..4, damage in any::<bool>(),
    ) {
        let hs: Vec<Header> = shapes
            .iter()
            .map(|s| {
                let mut s = s.clone();
                s.layout = if subnet { 2 } else { s.layout.min(1) };
                header(&s)
            })
            .collect();
        let bytes = if subnet {
            let payload: Vec<u8> = hs.iter().flat_map(enc).collect();
            let mut out = Vec::new();
            alloy_rlp::Header { list: true, payload_length: payload.len() }.encode(&mut out);
            out.extend_from_slice(&payload);
            out
        } else {
            enc(&hs)
        };
        let bytes = if damage { corrupt(bytes, at, x, cut) } else { bytes };
        assert_bounded_canonical(
            |b| dec_list(b, subnet),
            |v: &Vec<Header>| {
                let payload: Vec<u8> = v.iter().flat_map(enc).collect();
                let mut out = Vec::new();
                alloy_rlp::Header { list: true, payload_length: payload.len() }.encode(&mut out);
                out.extend_from_slice(&payload);
                out
            },
            Vec::len,
            MIN_HEADER,
            &bytes,
        );
    }
}
