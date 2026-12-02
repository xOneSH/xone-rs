#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! snap/1 decoding never panics on arbitrary bytes, and a message that decodes encodes back to
//! the same bytes. Same body as `fuzz/fuzz_targets/snap_messages.rs`; this runs in `cargo test`.

use proptest::prelude::*;
use xone_snap::codec::{Message, MESSAGE_COUNT};

fn check(sel: u8, body: &[u8]) {
    let code = u64::from(sel) % (MESSAGE_COUNT + 1);
    if let Ok(m) = Message::decode(code, body) {
        assert_eq!(m.code(), code);
        assert_eq!(m.encode(), body);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn arbitrary_bytes_never_panic(sel in any::<u8>(), body in proptest::collection::vec(any::<u8>(), 0..600)) {
        check(sel, &body);
    }

    // An RLP list header in front of random bytes reaches the field parsers.
    #[test]
    fn a_list_around_random_bytes_never_panics(sel in any::<u8>(), inner in proptest::collection::vec(any::<u8>(), 0..300)) {
        let n = u16::try_from(inner.len()).unwrap().to_be_bytes();
        let mut body = vec![0xf9, n[0], n[1]];
        body.extend(inner);
        check(sel, &body);
    }
}

/// Every message the codec encodes decodes to itself: the round trip of the fuzz oracle holds on
/// real shapes, not only on rejected input.
#[test]
fn empty_requests_round_trip() {
    let m = Message::GetByteCodes(xone_snap::codec::GetByteCodes {
        id: 7,
        hashes: vec![],
        bytes: 1,
    });
    let body = m.encode();
    assert_eq!(Message::decode(m.code(), &body).unwrap(), m);
}

/// 2,558 path sets of 4,096 empty paths fit in 10 MiB but would allocate about
/// 335 MB of `Bytes`. The paths of all sets share one cap of 4,096, so two full sets are already
/// refused; a request at the cap still decodes.
#[test]
fn get_trie_nodes_caps_paths_across_all_sets() {
    use alloy_primitives::{Bytes, B256};
    use xone_snap::codec::{CodecError, GetTrieNodes, MAX_REQUEST_ITEMS};
    let req = |sets: usize, per: usize| {
        Message::GetTrieNodes(GetTrieNodes {
            id: 1,
            root: B256::ZERO,
            paths: vec![vec![Bytes::new(); per]; sets],
            bytes: 1 << 20,
        })
    };
    let big = req(2, MAX_REQUEST_ITEMS);
    let body = big.encode();
    assert!(matches!(
        Message::decode(big.code(), &body),
        Err(CodecError::TooMany { what: "paths", .. })
    ));
    let at_cap = req(4, MAX_REQUEST_ITEMS / 4);
    assert_eq!(
        Message::decode(at_cap.code(), &at_cap.encode()).unwrap(),
        at_cap
    );
    let over = req(4, MAX_REQUEST_ITEMS / 4 + 1);
    assert!(Message::decode(over.code(), &over.encode()).is_err());
}
