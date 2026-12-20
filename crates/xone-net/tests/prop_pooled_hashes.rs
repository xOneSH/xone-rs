//! Property (peer-input bounds): a NewPooledHashes message decodes only when its types, sizes
//! and hashes have one length no larger than the 4096-item announcement cap, and then it
//! round-trips. Anything else is refused before the lists are built (an old decoder had no
//! item cap and no equal-length check; since fixed).

use alloy_primitives::{Bytes, B256};
use proptest::prelude::*;
use xone_net::eth::NewPooledHashes;

/// The announcement cap, written as a literal: it is the invariant, not a re-export.
const CAP: usize = 4096;

fn len() -> impl Strategy<Value = usize> {
    prop_oneof![0..=64usize, (CAP - 2)..=(CAP + 2), (CAP + 3)..=(3 * CAP)]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn decode_accepts_only_equal_lengths_within_the_cap(
        n in len(),
        skew in prop_oneof![3 => Just((0usize, 0usize)), 1 => (0..3usize, 0..3usize)],
        size in any::<u64>(),
        with_mask in any::<bool>(),
    ) {
        let (ds, dh) = skew;
        let msg = NewPooledHashes {
            types: Bytes::from(vec![2u8; n]),
            sizes: vec![size; n + ds],
            hashes: vec![B256::repeat_byte(7); n + dh],
            mask: with_mask.then_some([0xffu8; 16]),
            sources: None,
            nonces: None,
        };
        let wire = msg.encode();
        let got = NewPooledHashes::decode(&wire);
        let valid = ds == 0 && dh == 0 && n <= CAP;
        if valid {
            prop_assert_eq!(got.ok(), Some(msg));
        } else {
            prop_assert!(got.is_err(), "n={} skew={:?} decoded", n, skew);
        }
    }
}
