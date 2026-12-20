//! Property group P6: BlockBodies and NewBlock decode is bounded and canonical. A message
//! decodes only when its raw items (transactions, withdrawals, plus one per body) fit the
//! per-message budget, and then it re-encodes to the same bytes. One-byte items cost one wire byte
//! each, so without the budget a 10 MiB frame decodes to ~64 bytes of heap per wire byte (an
//! earlier bug, since fixed).

#[path = "../../xone-primitives/tests/common/bounded_canonical.rs"]
mod bounded_canonical;
use alloy_primitives::{Bytes, U256};
use bounded_canonical::assert_bounded_canonical;
use proptest::prelude::*;
use xone_net::eth::{self, codes, Block, BlockBody, Framing, Message, NewBlock, Raw};
use xone_primitives::Header;

/// The budget, written as a literal: the smallest withdrawal encodes in 25 bytes, so a 10 MiB
/// message holds at most 10 MiB / 24 items.
const CAP: usize = 10 * 1024 * 1024 / 24;

fn total() -> impl Strategy<Value = usize> {
    prop_oneof![
        0..=64usize,
        (CAP - 2)..=(CAP + 2),
        (CAP + 3)..=(CAP + CAP / 4)
    ]
}

fn raws(n: usize) -> Vec<Raw> {
    vec![Raw(Bytes::from_static(&[0x01])); n]
}

/// Split `n` items over `parts` lists, the first taking `first`/256 of them.
fn split(n: usize, parts: usize, first: u8) -> Vec<usize> {
    let head = n * usize::from(first) / 256;
    let rest = n - head;
    let mut v = vec![head];
    for i in 1..parts {
        v.push(rest / (parts - 1) + usize::from(i <= rest % (parts - 1)));
    }
    v
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn block_bodies_decode_only_within_the_item_budget_and_round_trip(
        n in total(),
        bodies in 1usize..=4,
        first in any::<u8>(),
        withdrawals in any::<bool>(),
    ) {
        // `n` counts every item the budget charges: one per body plus its raw items.
        let items = n.saturating_sub(bodies);
        let lists = if withdrawals { 2 * bodies } else { bodies };
        let counts = if lists == 1 { vec![items] } else { split(items, lists, first) };
        let bodies: Vec<BlockBody> = (0..bodies)
            .map(|b| BlockBody {
                transactions: raws(counts[b]),
                uncles: vec![],
                withdrawals: withdrawals.then(|| raws(counts[bodies + b])),
            })
            .collect();
        let charged = bodies.len() + counts.iter().sum::<usize>();
        let msg = Message::BlockBodies { id: None, bodies };
        let (_, wire) = eth::encode(Framing::Bare, &msg).unwrap();
        let got = eth::decode(Framing::Bare, codes::BLOCK_BODIES, &wire);
        if charged <= CAP {
            let got = got.unwrap();
            prop_assert_eq!(&got, &msg);
            prop_assert_eq!(eth::encode(Framing::Bare, &got).unwrap().1, wire);
        } else {
            prop_assert!(got.is_err(), "{} items decoded", charged);
        }
    }

    #[test]
    fn new_block_decodes_only_within_the_item_budget_and_round_trips(
        n in total(),
        first in any::<u8>(),
        withdrawals in any::<bool>(),
    ) {
        let counts = if withdrawals { split(n, 2, first) } else { vec![n] };
        let block = Block {
            // an XDC header as the wire vectors carry one (a default header is not canonical)
            header: Header {
                difficulty: U256::from(1),
                number: 1234,
                extra_data: Bytes::from_static(&[2, 0xc0]),
                validators: Bytes::from_static(&[0xaa, 0xbb]),
                validator: (0..65u8).collect::<Vec<_>>().into(),
                ..Default::default()
            },
            transactions: raws(counts[0]),
            uncles: vec![],
            withdrawals: withdrawals.then(|| raws(counts[1])),
        };
        let msg = Message::NewBlock(Box::new(NewBlock { block, td: U256::from(1) }));
        let (_, wire) = eth::encode(Framing::Bare, &msg).unwrap();
        let got = eth::decode(Framing::Bare, codes::NEW_BLOCK, &wire);
        if n <= CAP {
            let got = got.unwrap();
            prop_assert_eq!(&got, &msg);
            prop_assert_eq!(eth::encode(Framing::Bare, &got).unwrap().1, wire);
        } else {
            prop_assert!(got.is_err(), "{} items decoded", n);
        }
    }

}

// Cheap per case, and one random byte flip rarely lands on a length prefix that still decodes
// (about 1 in 9000), so this needs many cases: a decoder that accepts trailing bytes after the
// withdrawals list fails it at 20000 cases but not at 64. The item bound is weak (every raw item
// is at least one wire byte); the canonical round trip is the property that bites.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(20000))]

    /// The shared P6 helper on BlockBodies bytes, intact and damaged: whatever decodes
    /// re-encodes to the same bytes (a damaged length prefix that still decodes would be
    /// non-canonical and fail here).
    #[test]
    fn block_bodies_are_bounded_and_canonical_under_damage(
        txs in 0..64usize,
        ws in 0..64usize,
        withdrawals in any::<bool>(),
        at in any::<usize>(), x in 1..=255u8, cut in 0..4usize, damage in any::<bool>(),
    ) {
        let msg = Message::BlockBodies {
            id: None,
            bodies: vec![BlockBody {
                transactions: raws(txs),
                uncles: vec![],
                withdrawals: withdrawals.then(|| raws(ws)),
            }],
        };
        let (_, mut wire) = eth::encode(Framing::Bare, &msg).unwrap();
        if damage && !wire.is_empty() {
            let i = at % wire.len();
            wire[i] ^= x;
            wire.truncate(wire.len() - cut.min(wire.len()));
        }
        assert_bounded_canonical(
            |b| eth::decode(Framing::Bare, codes::BLOCK_BODIES, b),
            |m| eth::encode(Framing::Bare, m).unwrap().1,
            |m| match m {
                Message::BlockBodies { bodies, .. } => bodies
                    .iter()
                    .map(|b| b.transactions.len() + b.withdrawals.as_ref().map_or(0, Vec::len))
                    .sum(),
                _ => 0,
            },
            1,
            &wire,
        );
    }
}
