//! `xone db verify-history`: re-derive the transactions root, withdrawals root, receipts root and
//! logs bloom of every stored block from the body and receipts on disk, and compare them with the
//! canonical header. Nothing is written to the store.
//!
//! The same checks an import runs (`BodyVerifier`) decide each block, so the command and the
//! importer cannot disagree. A block below the first block that has a body and receipts is
//! counted as pruned and skipped (a `--history.*` setting or `--history.pre-merge=drop` removes
//! history from the bottom). A block above it that lacks its body or receipts is a mismatch.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;

use alloy_primitives::{Bytes, B256};
use xone_chainspec::ChainSpec;
use xone_consensus::verify::{Body, BodyVerifier};
use xone_primitives::Header;

use crate::services::core::Core;

/// Where the stored blocks are read from: the store of a [`Core`], or a test double.
pub trait Source: Sync {
    /// The canonical header of block `n` and its hash.
    fn header(&self, n: u64) -> Option<(Header, B256)>;
    fn body(&self, n: u64, hash: B256) -> Option<Body>;
    fn receipts(&self, n: u64, hash: B256) -> Option<Vec<Bytes>>;
}

impl Source for Core {
    fn header(&self, n: u64) -> Option<(Header, B256)> {
        let h = self.hist.read();
        let hash = h.hash_at(n)?;
        Some((h.header_by_hash(hash)?.into_owned(), hash))
    }
    fn body(&self, n: u64, hash: B256) -> Option<Body> {
        Core::body(self, n, hash)
    }
    fn receipts(&self, n: u64, hash: B256) -> Option<Vec<Bytes>> {
        Core::receipts(self, n, hash)
    }
}

/// One stored block that does not match its header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    pub number: u64,
    pub hash: String,
    pub why: String,
}

impl Mismatch {
    pub fn json(&self) -> String {
        serde_json::json!({"number": self.number, "hash": self.hash, "mismatch": self.why})
            .to_string()
    }
}

/// The result of one run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Blocks whose body and receipts were read and checked.
    pub checked: u64,
    /// Blocks below the first stored body: pruned history, not checked.
    pub pruned: u64,
    /// The first `limit` mismatches by block number.
    pub bad: Vec<Mismatch>,
    /// Every mismatch found, also the ones past `limit`.
    pub bad_total: u64,
}

/// What one block came to.
enum Verdict {
    Ok,
    /// No body or no receipts in the store.
    NotStored,
    Bad(Mismatch),
}

fn check_block(spec: &ChainSpec, src: &dyn Source, n: u64) -> Verdict {
    let Some((header, hash)) = src.header(n) else {
        return Verdict::Bad(Mismatch {
            number: n,
            hash: String::new(),
            why: "header not stored".into(),
        });
    };
    let (Some(body), Some(receipts)) = (src.body(n, hash), src.receipts(n, hash)) else {
        return Verdict::NotStored;
    };
    match BodyVerifier::new(spec).verify(&header, &body, &receipts) {
        Ok(()) => Verdict::Ok,
        Err(e) => Verdict::Bad(Mismatch {
            number: n,
            hash: format!("{hash:#x}"),
            why: e.to_string(),
        }),
    }
}

/// Checks `from..=to` with `threads` workers taking `chunk` blocks each from a shared counter.
/// The report keeps at most `limit` mismatches (the count of all of them is kept).
pub fn run(
    spec: &ChainSpec,
    src: &dyn Source,
    from: u64,
    to: u64,
    threads: usize,
    chunk: u64,
    limit: usize,
) -> Report {
    let chunk = chunk.max(1);
    let next = AtomicU64::new(from);
    let first_stored = AtomicU64::new(u64::MAX);
    let all = Mutex::new((Report::default(), Vec::<u64>::new()));
    std::thread::scope(|s| {
        for _ in 0..threads.max(1) {
            s.spawn(|| loop {
                let a = next.fetch_add(chunk, Relaxed);
                if a > to {
                    break;
                }
                let b = a.saturating_add(chunk - 1).min(to);
                let mut checked = 0;
                let mut not_stored = Vec::new();
                let mut bad = Vec::new();
                for n in a..=b {
                    match check_block(spec, src, n) {
                        Verdict::Ok => {
                            checked += 1;
                            first_stored.fetch_min(n, Relaxed);
                        }
                        Verdict::NotStored => not_stored.push(n),
                        Verdict::Bad(m) => {
                            checked += 1;
                            first_stored.fetch_min(n, Relaxed);
                            bad.push(m);
                        }
                    }
                }
                let mut g = all.lock().unwrap_or_else(|e| e.into_inner());
                g.0.checked += checked;
                g.0.bad_total += bad.len() as u64;
                g.0.bad.extend(bad);
                g.1.extend(not_stored);
            });
        }
    });
    let (mut report, not_stored) = all.into_inner().unwrap_or_else(|e| e.into_inner());
    let first = first_stored.load(Relaxed);
    for n in not_stored {
        if n < first {
            report.pruned += 1;
        } else {
            report.bad_total += 1;
            report.bad.push(Mismatch {
                number: n,
                hash: src
                    .header(n)
                    .map_or(String::new(), |(_, h)| format!("{h:#x}")),
                why: "body or receipts not stored above the first stored block".into(),
            });
        }
    }
    report.bad.sort_by_key(|m| m.number);
    report.bad.truncate(limit.max(1));
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::keccak256;
    use alloy_trie::root::ordered_trie_root_encoded;
    use alloy_trie::EMPTY_ROOT_HASH;
    use std::collections::HashMap;

    type Stored = (Header, B256, Option<Body>, Option<Vec<Bytes>>);

    struct Mem {
        blocks: HashMap<u64, Stored>,
    }

    impl Source for Mem {
        fn header(&self, n: u64) -> Option<(Header, B256)> {
            self.blocks.get(&n).map(|b| (b.0.clone(), b.1))
        }
        fn body(&self, n: u64, _: B256) -> Option<Body> {
            self.blocks.get(&n)?.2.clone()
        }
        fn receipts(&self, n: u64, _: B256) -> Option<Vec<Bytes>> {
            self.blocks.get(&n)?.3.clone()
        }
    }

    /// An empty block: no transactions, no uncles, no logs.
    fn empty(n: u64) -> Stored {
        let header = Header {
            number: n,
            uncle_hash: keccak256([alloy_rlp::EMPTY_LIST_CODE]),
            tx_root: EMPTY_ROOT_HASH,
            receipt_root: ordered_trie_root_encoded::<Vec<u8>>(&[]),
            ..Header::default()
        };
        let body = Body {
            transactions: vec![],
            uncles: vec![],
            withdrawals: None,
        };
        (
            header,
            B256::repeat_byte(n as u8 + 1),
            Some(body),
            Some(vec![]),
        )
    }

    fn chain(n: u64) -> Mem {
        Mem {
            blocks: (1..=n).map(|i| (i, empty(i))).collect(),
        }
    }

    fn run_all(m: &Mem, to: u64) -> Report {
        run(&xone_chainspec::devnet(), m, 1, to, 3, 2, 10)
    }

    #[test]
    fn a_consistent_range_has_no_mismatch() {
        let r = run_all(&chain(7), 7);
        assert_eq!((r.checked, r.pruned, r.bad_total), (7, 0, 0));
        assert!(r.bad.is_empty());
    }

    #[test]
    fn a_wrong_transactions_root_is_reported_with_its_block() {
        let mut m = chain(5);
        m.blocks.get_mut(&3).unwrap().0.tx_root = B256::repeat_byte(9);
        let r = run_all(&m, 5);
        assert_eq!(r.bad_total, 1);
        assert_eq!(r.bad[0].number, 3);
        assert!(
            r.bad[0].why.to_lowercase().contains("root"),
            "{}",
            r.bad[0].why
        );
    }

    #[test]
    fn a_receipts_root_or_bloom_that_differs_is_reported() {
        let mut m = chain(6);
        m.blocks.get_mut(&2).unwrap().0.receipt_root = B256::repeat_byte(7);
        m.blocks.get_mut(&5).unwrap().0.bloom.0[0] = 1;
        let r = run_all(&m, 6);
        assert_eq!(r.bad_total, 2);
        assert_eq!(r.bad.iter().map(|b| b.number).collect::<Vec<_>>(), [2, 5]);
    }

    #[test]
    fn a_receipt_count_that_differs_from_the_transactions_is_reported() {
        let mut m = chain(4);
        m.blocks.get_mut(&4).unwrap().3 = Some(vec![Bytes::from_static(&[0xc0])]);
        let r = run_all(&m, 4);
        assert_eq!(r.bad_total, 1);
        assert_eq!(r.bad[0].number, 4);
    }

    #[test]
    fn a_withdrawals_root_that_differs_is_reported() {
        let mut m = chain(3);
        let b = m.blocks.get_mut(&2).unwrap();
        b.0.withdrawals_hash = Some(B256::repeat_byte(5));
        b.2.as_mut().unwrap().withdrawals = Some(vec![]);
        let mut eth = xone_chainspec::devnet();
        eth.ethereum_rules = true;
        let r = run(&eth, &m, 1, 3, 1, 10, 10);
        assert!(r.bad.iter().any(|b| b.number == 2), "{r:?}");
    }

    #[test]
    fn pruned_blocks_at_the_bottom_are_skipped_and_a_hole_above_is_a_mismatch() {
        let mut m = chain(8);
        for n in 1..=3 {
            let b = m.blocks.get_mut(&n).unwrap();
            b.2 = None;
            b.3 = None;
        }
        let r = run_all(&m, 8);
        assert_eq!((r.checked, r.pruned, r.bad_total), (5, 3, 0));
        m.blocks.get_mut(&6).unwrap().3 = None;
        let r = run_all(&m, 8);
        assert_eq!((r.checked, r.pruned, r.bad_total), (4, 3, 1));
        assert_eq!(r.bad[0].number, 6);
        assert!(r.bad[0].why.contains("not stored"));
    }

    #[test]
    fn a_missing_header_is_a_mismatch_and_the_limit_caps_the_list() {
        let mut m = chain(6);
        m.blocks.remove(&4);
        for n in [1, 2, 3] {
            m.blocks.get_mut(&n).unwrap().0.tx_root = B256::repeat_byte(1);
        }
        let r = run(&xone_chainspec::devnet(), &m, 1, 6, 2, 2, 2);
        assert_eq!(r.bad_total, 4);
        assert_eq!(r.bad.len(), 2);
        assert_eq!(r.bad.iter().map(|b| b.number).collect::<Vec<_>>(), [1, 2]);
    }
}
