#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)]
//! Freeze crash points K-freeze-1..4 and the fail-stop path of `freeze_one` (tests/fault/PLAN.md
//! section 5). A chunk closed by `freeze_below` is frozen to `.seg.v2`; a crash anywhere in
//! that leaves either v1 authoritative (no sidecar) or v2 authoritative (no v1) after restart.

mod support;
use support::{crash::*, *};
use xone_db::{
    fault::{Errno, MemDir, Pick},
    segments::{chunk_path, freeze::v2_path, freeze::v2_tmp_path, seg_dir, Probe, SegDir, SegFile},
    Cause, Durability, Segment,
};
use xone_fault::Scratch;
use xone_sync::store::{Store, StoreError};

const LABELS: [&str; 5] = ["m1", "m2", "m3", "m4", "m5"];

fn parts() -> Parts {
    Parts::new(true, 0, LABELS, 4)
}

/// Blocks 1..=5 with 4 per chunk: chunk 0 is closed, chunk 4 is active.
fn start(p: &Parts, sc: &Scratch, dir: MemDir) -> MStore {
    let chain = p.chain(p.fresh_on(sc, dir));
    for l in LABELS {
        chain.insert(p.t.block(l), 0).unwrap();
    }
    chain.into_store()
}

fn names() -> [[String; 3]; 3] {
    [Segment::Headers, Segment::Bodies, Segment::Receipts]
        .map(|s| [chunk_path(s, 0), v2_path(s, 0), v2_tmp_path(s, 0)])
}

#[test]
fn a_crash_at_every_freeze_point_leaves_one_authoritative_file_after_restart() {
    let p = parts();
    for point in ["K-freeze-1", "K-freeze-2", "K-freeze-3", "K-freeze-4"] {
        for pick in [Pick::Everything, Pick::Nothing] {
            let sc = Scratch::new("freeze");
            let dir = MemDir::new();
            let mut store = start(&p, &sc, dir.clone());
            dir.arm(point, Probe::Crash, 0);
            let r = store.freeze_below(4);
            assert!(r.is_err(), "{point}: the crash was not reached");
            let dead = take_any(store);
            let (isc, img) = dead.image(pick);
            let (_, res) = restart(&p, &isc, img.clone());
            let (chain, _) = res.unwrap_or_else(|e| panic!("{point} {pick:?}: restart: {e}"));
            let mut store = chain.into_store();
            for [v1, v2, tmp] in names() {
                assert!(!img.exists(&tmp), "{point} {pick:?}: orphan {tmp}");
                // v1 xor v2: a committed freeze (K-freeze-4 with its commit) keeps only v2
                assert_ne!(
                    img.exists(&v1),
                    img.exists(&v2),
                    "{point} {pick:?}: v1={} v2={}",
                    img.exists(&v1),
                    img.exists(&v2)
                );
            }
            if point == "K-freeze-4" {
                // the crash stops at the first chunk frozen: headers
                let [v1, v2, _] = &names()[0];
                assert!(!img.exists(v1) && img.exists(v2), "{pick:?}: v1 leaked");
            }
            // the freeze finishes after the restart and every block still reads
            store.freeze_below(4).unwrap();
            for n in 1..=5 {
                assert!(store.canonical_block(n).unwrap().is_some(), "{point}: #{n}");
            }
        }
    }
}

/// A build off the store lock that created its tmp file after a prune removed the chunk leaves a tmp
/// file with no v1 or v2 beside it (the crash comes before the refused publish discards it): the
/// restart removes it, whatever the crash point of the freeze before.
#[test]
fn a_lone_tmp_file_is_removed_after_a_restart() {
    let p = parts();
    for point in [
        None,
        Some("K-freeze-1"),
        Some("K-freeze-2"),
        Some("K-freeze-4"),
    ] {
        for pick in [Pick::Everything, Pick::Nothing] {
            let sc = Scratch::new("freeze-lone-tmp");
            let dir = MemDir::new();
            let mut store = start(&p, &sc, dir.clone());
            if let Some(point) = point {
                dir.arm(point, Probe::Crash, 0);
                assert!(store.freeze_below(4).is_err(), "{point}: no crash");
            }
            let lone = v2_tmp_path(Segment::Bodies, 8);
            let mut f = dir.create(&lone).unwrap();
            f.write_at(0, b"XSEG").unwrap();
            f.sync_all().unwrap();
            dir.sync(seg_dir(Segment::Bodies)).unwrap();
            let dead = take_any(store);
            let (isc, img) = dead.image(pick);
            assert!(
                img.exists(&lone),
                "{point:?} {pick:?}: the image lost the tmp file"
            );
            let (_, res) = restart(&p, &isc, img.clone());
            let (chain, _) = res.unwrap_or_else(|e| panic!("{point:?} {pick:?}: restart: {e}"));
            let mut store = chain.into_store();
            assert!(!img.exists(&lone), "{point:?} {pick:?}: a lone tmp file");
            for [v1, v2, tmp] in names() {
                assert!(!img.exists(&tmp), "{point:?} {pick:?}: orphan {tmp}");
                assert_ne!(img.exists(&v1), img.exists(&v2), "{point:?} {pick:?}: {v1}");
            }
            store.freeze_below(4).unwrap();
            for n in 1..=5 {
                assert!(
                    store.canonical_block(n).unwrap().is_some(),
                    "{point:?}: #{n}"
                );
            }
        }
    }
}

fn is_degraded(e: &StoreError) -> bool {
    matches!(e, StoreError::Degraded(_))
}

#[test]
fn a_full_disk_or_failed_sync_while_freezing_is_degraded_not_damaged() {
    let p = parts();
    let mut seen = 0;
    for (label, no_space) in [("enospc", true), ("eio", false)] {
        for nth in 1.. {
            let sc = Scratch::new("freeze-io");
            let dir = MemDir::new();
            let mut store = start(&p, &sc, dir.clone());
            if no_space {
                dir.fail_write(nth, Errno::Enospc, false);
            } else {
                dir.fail_sync(nth, Errno::Eio);
            }
            let Err(e) = store.freeze_below(4) else {
                break;
            };
            seen += 1;
            assert!(is_degraded(&e), "{label} {nth}: {e}");
            let d = store.durability();
            assert!(
                matches!(
                    d,
                    Durability::Degraded(Cause::NoSpace | Cause::Io | Cause::FsyncFailed)
                ),
                "{label} {nth}: {d:?}"
            );
        }
    }
    assert!(seen > 0);
}
