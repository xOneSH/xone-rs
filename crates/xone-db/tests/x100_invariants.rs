//! x100 invariant audit: manifest codec and restart reconciliation (ADR-005 s.6-7).
use proptest::prelude::*;
use xone_db::*;

fn entry(seg: Segment, first: u64, last: u64, len: u64) -> SegmentEntry {
    SegmentEntry {
        segment: seg,
        first_block: first,
        last_block: last,
        len,
        tail_digest: B256::repeat_byte(1),
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 50_000, ..ProptestConfig::default() })]
    /// decode never panics; whatever it accepts re-encodes to the same bytes.
    #[test]
    fn manifest_decode_total(b in proptest::collection::vec(any::<u8>(), 0..300)) {
        if let Ok(m) = Manifest::decode(&b) { prop_assert_eq!(m.encode(), b); }
    }
    #[test]
    fn manifest_round_trip(g in any::<u64>(), h in any::<u64>(), f in any::<[u64; 3]>(), l in any::<[u64; 3]>()) {
        let m = Manifest { generation: g, head_number: h, head_hash: B256::repeat_byte(7),
            entries: [entry(Segment::Headers, f[0], h, l[0]), entry(Segment::Bodies, f[1], h, l[1]), entry(Segment::Receipts, f[2], h, l[2])] };
        prop_assert_eq!(Manifest::decode(&m.encode()), Ok(m));
    }
    /// Ready/Repair only for a manifest whose entries are a real retained range: first_block <= last_block
    /// (ADR-005 s.6.3/10: first_block is the first retained block, unwind below it is refused).
    #[test]
    fn reconcile_accepts_only_sane_ranges(h in 0u64..10, f in proptest::array::uniform3(0u64..20), extra in 0u64..3) {
        let m = Manifest { generation: 1, head_number: h, head_hash: B256::ZERO,
            entries: [entry(Segment::Headers, f[0], h, 100), entry(Segment::Bodies, f[1], h, 100), entry(Segment::Receipts, f[2], h, 100)] };
        let tails: Vec<_> = Segment::ALL.iter().map(|&s| SegmentTail { segment: s, present: true, file_len: 100 + extra, committed_tail_ok: true, ahead_frames: extra }).collect();
        let r = reconcile(1, &ManifestState::Ok(Box::new(m.clone())), &tails);
        if matches!(r, Recovery::Ready | Recovery::Repair(_)) {
            prop_assert!(m.entries.iter().all(|e| e.first_block <= e.last_block), "accepted {m:?} -> {r:?}");
        }
    }
}
