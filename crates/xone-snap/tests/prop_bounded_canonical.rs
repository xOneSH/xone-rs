//! P6: snap/1 request decoders are bounded and canonical. Path sets share one cap on
//! all their paths together, so a message with set and path counts around the
//! cap decodes only within it, and what decodes re-encodes to the same bytes.

#[path = "../../xone-primitives/tests/common/bounded_canonical.rs"]
mod bounded_canonical;
use alloy_primitives::{Bytes, B256};
use bounded_canonical::assert_bounded_canonical;
use proptest::prelude::*;
use xone_snap::codec::{GetByteCodes, GetTrieNodes, Message, MAX_REQUEST_ITEMS};

fn paths_in(m: &Message) -> usize {
    match m {
        Message::GetTrieNodes(g) => g.paths.iter().map(Vec::len).sum(),
        Message::GetByteCodes(g) => g.hashes.len(),
        _ => 0,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn requests_are_bounded_and_canonical(
        sets in 1..6usize,
        total in prop_oneof![0..=16usize, (MAX_REQUEST_ITEMS - 2)..=(MAX_REQUEST_ITEMS + 2), Just(2 * MAX_REQUEST_ITEMS)],
        codes in any::<bool>(),
    ) {
        let m = if codes {
            Message::GetByteCodes(GetByteCodes { id: 1, hashes: vec![B256::ZERO; total], bytes: 1 })
        } else {
            let per = total / sets;
            let mut paths = vec![vec![Bytes::new(); per]; sets];
            paths[0].extend(vec![Bytes::new(); total - per * sets]);
            Message::GetTrieNodes(GetTrieNodes { id: 1, root: B256::ZERO, paths, bytes: 1 })
        };
        let wire = m.encode();
        let code = m.code();
        // an empty path is one byte (0x80); a hash is 33
        let min = if codes { 33 } else { 1 };
        assert_bounded_canonical(|b| Message::decode(code, b), Message::encode, paths_in, min, &wire);
        if !codes {
            // the shared cap is the invariant: over it must be refused, not just bounded
            prop_assert_eq!(Message::decode(code, &wire).is_ok(), total <= MAX_REQUEST_ITEMS, "total={}", total);
        }
    }
}
