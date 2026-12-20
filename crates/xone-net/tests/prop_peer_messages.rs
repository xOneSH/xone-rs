#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Property P7 (peer input, eth protocol): whatever bytes a peer sends under any message code,
//! framing and eth version, the decoder returns (no panic, no stall). Inputs are random bytes,
//! hostile RLP prefixes (huge declared lengths, deep nesting) and mutations of valid messages.

use std::time::{Duration, Instant};

use alloy_primitives::B256;
use proptest::prelude::*;
use xone_net::eth::{self, BlockAnnounce, Framing, Message};

fn seeds() -> Vec<(Framing, u64, u64, Vec<u8>)> {
    let msgs = [
        Message::NewBlockHashes(vec![
            BlockAnnounce {
                hash: B256::repeat_byte(1),
                number: 7
            };
            3
        ]),
        Message::GetBlockBodies {
            id: Some(9),
            hashes: vec![B256::repeat_byte(2); 4],
        },
        Message::GetPooledTransactions {
            id: Some(9),
            hashes: vec![B256::repeat_byte(3); 4],
        },
    ];
    let mut out = Vec::new();
    for f in [Framing::Bare, Framing::RequestId] {
        for v in [100u64, 68, 72] {
            for m in &msgs {
                if let Ok((code, body)) = eth::encode_for(f, v, m) {
                    out.push((f, v, code, body));
                }
            }
        }
    }
    out
}

/// A canonical (minimal-length) RLP list header for a payload of `len` bytes.
fn list_header(len: usize) -> Vec<u8> {
    if len < 56 {
        vec![0xc0 + u8::try_from(len).unwrap()]
    } else {
        let be = len.to_be_bytes();
        let lead = be.iter().take_while(|b| **b == 0).count();
        let mut h = vec![0xf7 + u8::try_from(be.len() - lead).unwrap()];
        h.extend_from_slice(&be[lead..]);
        h
    }
}

/// `n` one-item lists around an empty string.
fn nest(n: usize) -> Vec<u8> {
    let mut b = vec![0x80u8];
    for _ in 0..n {
        let mut w = list_header(b.len());
        w.extend_from_slice(&b);
        b = w;
    }
    b
}

/// Transactions body: a list holding the one item.
fn decode_tx_item(item: Vec<u8>) -> Result<Message, eth::WireError> {
    let mut body = list_header(item.len());
    body.extend_from_slice(&item);
    eth::decode(Framing::Bare, eth::codes::TRANSACTIONS, &body)
}

fn hostile() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..512),
        // declared payload far beyond what follows, long and short forms
        (0xf8u8..=0xffu8, prop::collection::vec(any::<u8>(), 0..16)).prop_map(|(p, mut t)| {
            t.insert(0, p);
            t
        }),
        (1usize..3000).prop_map(nest),
    ]
}

fn mutated() -> impl Strategy<Value = (Framing, u64, u64, Vec<u8>)> {
    let s = seeds();
    (
        0..s.len(),
        any::<prop::sample::Index>(),
        any::<u8>(),
        0..3u8,
    )
        .prop_map(move |(i, at, b, how)| {
            let (f, v, c, mut body) = s[i].clone();
            let k = at.index(body.len());
            match how {
                0 => body[k] ^= b | 1,
                1 => body.truncate(k),
                _ => body.insert(k, b),
            }
            (f, v, c, body)
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn hostile_messages_decode_without_panic_or_stall(
        pick in prop_oneof![
            (any::<bool>(), prop::sample::select(vec![100u64, 66, 68, 70, 72]), 0u64..0x20, hostile())
                .prop_map(|(r, v, c, b)| (if r { Framing::RequestId } else { Framing::Bare }, v, c, b)),
            mutated(),
        ],
        subnet in any::<bool>(),
    ) {
        let (f, v, code, body) = pick;
        let t = Instant::now();
        let _ = eth::decode_for_layout(f, v, code, &body, subnet);
        prop_assert!(t.elapsed() < Duration::from_secs(2), "decode stalled on {} bytes", body.len());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    /// A transaction item nested deeper than the decoder allows is refused, not recursed into.
    #[test]
    fn deeply_nested_items_are_refused(n in 33usize..3000) {
        // canonical headers, so the refusal comes from the depth guard and not from the framing
        let e = decode_tx_item(nest(n)).unwrap_err();
        prop_assert!(e.to_string().contains("nesting too deep"), "refused for another reason: {e}");
        prop_assert!(decode_tx_item(nest(n % 30)).is_ok(), "control: shallow item refused");
    }
}
