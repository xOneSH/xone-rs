//! History backfill after snap sync: download headers, bodies and receipts
//! below the current manifest `first_block`, down to a configurable barrier.
//! The live follower does not share this path's request inflight.

use alloy_primitives::Bytes;
use xone_chainspec::ChainSpec;
use xone_consensus::verify::{Body, BodyError, BodyVerifier};
use xone_primitives::Header;

/// Default number of blocks in one verified backfill batch.
pub const BATCH: u64 = 128;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum BackfillError {
    #[error("empty backfill batch")]
    Empty,
    #[error("headers are not a contiguous parent-hash chain down from the held header")]
    Link,
    #[error("block {number}: {error}")]
    Body { number: u64, error: BodyError },
    #[error("batch {from}..={to} is not immediately below first_block {first}")]
    Gap { from: u64, to: u64, first: u64 },
}

/// Inclusive range to fetch next: just below `first`, not below `barrier`.
/// `None` when `first <= barrier`.
pub fn next_range(first: u64, barrier: u64, batch: u64) -> Option<(u64, u64)> {
    if first <= barrier || batch == 0 {
        return None;
    }
    let to = first - 1;
    let from = to.saturating_sub(batch.saturating_sub(1)).max(barrier);
    Some((from, to))
}

/// `headers` must be ascending `from..=to`. `held` is the already-stored header of `to + 1`.
pub fn verify_header_chain(held: &Header, headers: &[Header]) -> Result<(), BackfillError> {
    let Some(last) = headers.last() else {
        return Err(BackfillError::Empty);
    };
    if last.number + 1 != held.number || last.hash() != held.parent_hash {
        return Err(BackfillError::Link);
    }
    for w in headers.windows(2) {
        if w[1].number != w[0].number + 1 || w[1].parent_hash != w[0].hash() {
            return Err(BackfillError::Link);
        }
    }
    Ok(())
}

/// Bodies in header order, each matching the header's transaction root.
pub fn verify_bodies(
    spec: &ChainSpec,
    headers: &[Header],
    bodies: &[Body],
) -> Result<(), BackfillError> {
    if headers.len() != bodies.len() {
        return Err(BackfillError::Link);
    }
    let v = BodyVerifier::new(spec);
    for (h, b) in headers.iter().zip(bodies) {
        v.verify_body(h, b).map_err(|error| BackfillError::Body {
            number: h.number,
            error,
        })?;
    }
    Ok(())
}

/// Receipt lists in header order, each matching the header's receipt root and bloom.
pub fn verify_receipts(
    spec: &ChainSpec,
    headers: &[Header],
    bodies: &[Body],
    receipts: &[Vec<Bytes>],
) -> Result<(), BackfillError> {
    if headers.len() != receipts.len() || headers.len() != bodies.len() {
        return Err(BackfillError::Link);
    }
    let v = BodyVerifier::new(spec);
    for ((h, b), r) in headers.iter().zip(bodies).zip(receipts) {
        v.verify_receipts(h, b.transactions.len(), r)
            .map_err(|error| BackfillError::Body {
                number: h.number,
                error,
            })?;
    }
    Ok(())
}

/// A verified batch ready to write below the current first block.
#[derive(Debug, Clone)]
pub struct Batch {
    pub headers: Vec<Header>,
    pub bodies: Vec<Body>,
    pub receipts: Vec<Vec<Bytes>>,
}

impl Batch {
    pub fn from(&self) -> Option<u64> {
        self.headers.first().map(|h| h.number)
    }
    pub fn to(&self) -> Option<u64> {
        self.headers.last().map(|h| h.number)
    }
}

/// Require `headers` to end at `first - 1`.
pub fn require_contiguous(headers: &[Header], first: u64) -> Result<(), BackfillError> {
    match headers.last() {
        Some(h) if h.number + 1 == first => Ok(()),
        Some(h) => Err(BackfillError::Gap {
            from: headers[0].number,
            to: h.number,
            first,
        }),
        None => Err(BackfillError::Empty),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, U256};

    fn h(n: u64, parent: B256) -> Header {
        let mut x = Header {
            number: n,
            parent_hash: parent,
            gas_limit: 30_000_000,
            difficulty: U256::from(1u64),
            ..Header::default()
        };
        // unique extra so hashes differ
        x.extra_data = Bytes::from(n.to_be_bytes().to_vec());
        x
    }

    #[test]
    fn next_range_stops_at_the_barrier_and_the_batch_size() {
        assert_eq!(next_range(10, 10, 128), None);
        assert_eq!(next_range(10, 11, 128), None);
        assert_eq!(next_range(100, 0, 10), Some((90, 99)));
        assert_eq!(next_range(5, 0, 10), Some((0, 4)));
        assert_eq!(next_range(20, 15, 10), Some((15, 19)));
    }

    #[test]
    fn header_chain_must_hang_off_the_held_parent() {
        let g = h(0, B256::ZERO);
        let a = h(1, g.hash());
        let b = h(2, a.hash());
        let held = h(3, b.hash());
        verify_header_chain(&held, &[g.clone(), a.clone(), b.clone()]).unwrap();
        // a chain that links to the held header and is contiguous is fine from any start (spec/snap/backfill.md:
        // the headers must parent-hash-link to the held header; where the batch starts is the caller's range)
        verify_header_chain(&held, &[a.clone(), b.clone()]).unwrap();
        // a gap inside the batch, and a header whose parent is not the one before it, are refused
        assert!(verify_header_chain(&held, &[g.clone(), b.clone()]).is_err());
        let wrong_parent = h(2, B256::repeat_byte(9));
        assert!(verify_header_chain(&held, &[a, wrong_parent]).is_err());
        assert!(verify_header_chain(&held, &[]).is_err());
        let mut bad = g;
        bad.number = 0;
        assert!(verify_header_chain(&held, &[bad]).is_err());
    }

    /// A receipt list or body a peer tampers with is refused against the verified header
    /// (the root checks a history-follow node relies on instead of execution).
    #[test]
    fn tampered_receipts_and_bodies_are_refused() {
        use alloy_primitives::{Address, Log};
        use xone_consensus::verify::Receipt;
        let spec = xone_chainspec::mainnet();
        // a legacy transaction shape: nine fields, empty recipient
        let raw_tx = |n: u8| {
            let mut f = vec![Bytes::from(vec![n]); 9];
            f[3] = Bytes::new();
            Bytes::from(alloy_rlp::encode(f))
        };
        let tx = raw_tx(1);
        let receipt = |data: &'static [u8]| Receipt {
            tx_type: 0,
            post_state_or_status: Bytes::from_static(&[1]),
            cumulative_gas_used: 21_000,
            logs: vec![Log::new_unchecked(
                Address::repeat_byte(7),
                vec![B256::repeat_byte(1)],
                Bytes::from_static(data),
            )],
            frame: None,
        };
        let good = receipt(b"ok");
        let mut header = h(1, B256::ZERO);
        header.tx_root = alloy_trie::root::ordered_trie_root_encoded(std::slice::from_ref(&tx));
        header.receipt_root =
            alloy_trie::root::ordered_trie_root_encoded(&[good.encode_consensus()]);
        header.bloom = good.bloom();
        header.uncle_hash = alloy_primitives::keccak256([alloy_rlp::EMPTY_LIST_CODE]);
        let headers = [header];
        let bodies = [Body {
            transactions: vec![tx],
            ..Body::empty_for(&headers[0])
        }];
        verify_bodies(&spec, &headers, &bodies).unwrap();
        let rs = |r: &Receipt| vec![vec![Bytes::from(r.encode_consensus())]];
        verify_receipts(&spec, &headers, &bodies, &rs(&good)).unwrap();

        // same bloom, different log data: only the receipts root catches it
        let err = verify_receipts(&spec, &headers, &bodies, &rs(&receipt(b"no"))).unwrap_err();
        assert!(matches!(
            err,
            BackfillError::Body {
                number: 1,
                error: BodyError::ReceiptRootMismatch { .. }
            }
        ));
        // a dropped receipt and a swapped transaction are refused too
        assert!(verify_receipts(&spec, &headers, &bodies, &[vec![]]).is_err());
        let swapped = [Body {
            transactions: vec![raw_tx(2)],
            ..Body::empty_for(&headers[0])
        }];
        assert!(matches!(
            verify_bodies(&spec, &headers, &swapped),
            Err(BackfillError::Body {
                number: 1,
                error: BodyError::TxRootMismatch { .. }
            })
        ));
    }
}
