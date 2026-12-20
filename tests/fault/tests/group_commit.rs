#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)]
//! Group commit (`xone_sync::mdbx::Config::group_commit`, a node that does not sign): a `kill -9` loses
//! nothing, and a power loss goes back to the last steady point, whose blocks read back whole.

mod support;
use std::time::Duration;

use support::{crash, *};
use xone_db::{
    fault::{MemDir, Pick},
    Cause, Durability, Segment,
};
use xone_fault::{anchored, cfg, copy_dir, Arm, Scratch, Sink};
use xone_sync::store::Store;

#[test]
fn a_kill_loses_nothing_and_a_power_loss_returns_to_the_last_steady_point() {
    let mut obs = Sink::new("group-commit", 0);
    obs.require("kill-loses-nothing");
    obs.require("power-loss-steady");
    let p = Parts::new(false, 3, ["s1", "s2", "s3", "m4", "m5"], 4);
    let scratch = Scratch::new("group");
    let mut c = cfg(p.retention, p.bpf);
    c.group_commit = Some(Duration::from_secs(3600));
    let g = &p.t.blocks["s0"];
    let chain = p.chain(anchored(
        &scratch,
        MemDir::new(),
        g.block.header.clone(),
        Default::default(),
        c,
    ));
    for l in ["s1", "s2", "s3"] {
        chain.insert(p.t.block(l), 0).unwrap();
    }
    // deferred blocks: no signing on them
    assert_eq!(
        chain.with_store(|s| s.durability()),
        Durability::Degraded(Cause::GroupCommit)
    );
    chain.with_store_mut(|s| s.steady()).unwrap();
    assert_eq!(chain.with_store(|s| s.durability()), Durability::Durable);
    // what MDBX rolls back to after a crash of the system
    let steady = Scratch::new("group-steady");
    copy_dir(
        &scratch.path().join("chain.mdbx"),
        &steady.path().join("chain.mdbx"),
    );
    for l in ["m4", "m5"] {
        chain.insert(p.t.block(l), 0).unwrap();
    }
    let (path, dir) = chain.into_store().into_parts();

    // kill -9: the page cache holds every deferred write
    let killed = Scratch::new("group-kill");
    copy_dir(&path, &killed.path().join("chain.mdbx"));
    let (_, r) = crash::restart(&p, &killed, dir.crash(Pick::Everything));
    let (c, _) = r.unwrap();
    assert_eq!(label_of(&p.t, c.head().1), "m5");
    crash::assert_sound(c, &p.t);
    obs.observe("kill-loses-nothing", true, "head m5 after kill -9");

    // power loss: only synced segment bytes and the steady MDBX commit survive
    let (_, r) = crash::restart(&p, &steady, dir.crash(Pick::Nothing));
    let (c, _) = r.unwrap();
    assert_eq!(label_of(&p.t, c.head().1), "s3");
    crash::assert_sound(c, &p.t);
    obs.observe("power-loss-steady", true, "head s3 after power loss");
    obs.finish().expect("campaign observations");
}

/// An old datadir can hold the retired intent journal. Start-up deletes it, and a block
/// killed at K05 or K16 (where the old code had the journal on disk) leaves none in the crash image.
#[test]
fn start_up_removes_a_leftover_intent_journal_and_none_is_written() {
    use xone_db::segments::{SegDir, SegFile, JOURNAL, JOURNAL_TMP};
    use xone_sync::{store::KillPoint, testkit::Fault};
    for kp in [KillPoint::K05, KillPoint::K16] {
        let p = Parts::new(false, 3, ["s1", "s2"], 4);
        let sc = Scratch::new("journal-kill");
        let g = &p.t.blocks["s0"];
        let chain = p.chain(anchored(
            &sc,
            MemDir::new(),
            g.block.header.clone(),
            Default::default(),
            cfg(p.retention, p.bpf),
        ));
        chain.with_store_mut(|s| s.arm(kp, Fault::Kill, 0));
        assert!(
            chain.insert(p.t.block("s1"), 0).is_err(),
            "{kp:?} not reached"
        );
        let dead = crash::take_any(chain.into_store());
        for name in [JOURNAL, JOURNAL_TMP] {
            assert!(!dead.dir.exists(name), "{kp:?}: a block wrote {name}");
            assert!(
                !dead.dir.crash(Pick::Everything).exists(name),
                "{kp:?}: {name} in image"
            );
        }
    }
    let p = Parts::new(false, 3, ["s1", "s2"], 4);
    let sc = Scratch::new("journal-leftover");
    let g = &p.t.blocks["s0"];
    let chain = p.chain(anchored(
        &sc,
        MemDir::new(),
        g.block.header.clone(),
        Default::default(),
        cfg(p.retention, p.bpf),
    ));
    chain.insert(p.t.block("s1"), 0).unwrap();
    let dead = crash::take_any(chain.into_store());
    for name in [JOURNAL, JOURNAL_TMP] {
        let mut f = dead.dir.create(name).unwrap();
        f.write_at(0, b"XJN1 old").unwrap();
        f.sync_all().unwrap();
    }
    let (isc, img) = dead.image(Pick::Everything);
    let (_, r) = crash::restart(&p, &isc, img);
    let (c, _) = r.unwrap();
    c.with_store(|s| {
        assert!(!s.segs().dir.exists(JOURNAL));
        assert!(!s.segs().dir.exists(JOURNAL_TMP));
    });
}

/// With group commit on, a crash between the deferred syncs, at K06, K07 and K08 (each
/// segment staged, none synced), restarts to a consistent prefix. Two MDBX views: the kill -9 view
/// (the copy at death, every deferred write kept) and the power-loss view (the last steady commit,
/// every crash image of the unsynced segment operations). In both, each manifest entry's len is the
/// staged end of the head block and its SegIdx row exists, for every block up to the head.
#[test]
fn a_crash_at_k06_to_k08_between_deferred_syncs_restarts_to_a_consistent_prefix() {
    use xone_sync::{store::KillPoint, testkit::Fault};
    let mut obs = Sink::new("group-commit-k06-k08", 0);
    obs.require("k06-k08-prefix");
    let p = Parts::new(false, 3, ["s1", "s2", "s3", "m4", "m5"], 4);
    let mut images = 0;
    for kp in [KillPoint::K06, KillPoint::K07, KillPoint::K08] {
        for fault in [Fault::Kill, Fault::Power] {
            let scratch = Scratch::new("group-k06");
            let mut c = cfg(p.retention, p.bpf);
            c.group_commit = Some(Duration::from_secs(3600));
            let g = &p.t.blocks["s0"];
            let chain = p.chain(anchored(
                &scratch,
                MemDir::new(),
                g.block.header.clone(),
                Default::default(),
                c,
            ));
            for l in ["s1", "s2", "s3"] {
                chain.insert(p.t.block(l), 0).unwrap();
            }
            chain.with_store_mut(|s| s.steady()).unwrap();
            let steady = Scratch::new("group-k06-steady");
            copy_dir(
                &scratch.path().join("chain.mdbx"),
                &steady.path().join("chain.mdbx"),
            );
            chain.insert(p.t.block("m4"), 0).unwrap(); // deferred
            chain.with_store_mut(|s| s.arm(kp, fault, 0));
            assert!(
                chain.insert(p.t.block("m5"), 0).is_err(),
                "{kp:?} {fault:?} not reached"
            );
            let (path, dir) = chain.into_store().into_parts();
            // kill -9: the MDBX copy at death and everything the page cache holds
            let killed = Scratch::new("group-k06-kill");
            copy_dir(&path, &killed.path().join("chain.mdbx"));
            let (_, r) = crash::restart(&p, &killed, dir.crash(Pick::Everything));
            let (c, _) = r.unwrap_or_else(|e| panic!("{kp:?} {fault:?} kill: {e}"));
            assert_eq!(label_of(&p.t, c.head().1), "m4", "{kp:?} {fault:?} kill");
            assert_prefix(c, &p.t);
            // power loss: the steady MDBX commit, any subset of the unsynced segment operations
            let dead = crash::Dead {
                path: steady.path().join("chain.mdbx"),
                dir,
                published: (0, Default::default()),
                generation: 0,
            };
            for (_, pick) in dead.picks(3) {
                images += 1;
                let (isc, img) = dead.image(pick);
                let (_, r) = crash::restart(&p, &isc, img);
                let (c, _) = r.unwrap_or_else(|e| panic!("{kp:?} {fault:?} {pick:?}: {e}"));
                assert_eq!(
                    label_of(&p.t, c.head().1),
                    "s3",
                    "{kp:?} {fault:?} {pick:?}"
                );
                assert_prefix(c, &p.t);
            }
        }
    }
    obs.observe(
        "k06-k08-prefix",
        true,
        format!("{images} power-loss images"),
    );
    obs.finish().expect("campaign observations");
}

/// The restart is sound, and for every block up to the head the SegIdx row exists and the frame it
/// points to ends at the manifest length when the block is the head.
fn assert_prefix(chain: MChain, t: &Tree) {
    let store = crash::assert_sound(chain, t);
    let m = store.manifest().expect("a manifest").clone();
    for s in Segment::ALL {
        for n in m.entries[0].first_block..=m.head_number {
            assert!(
                matches!(store.segment_frame(s, n), Ok(Some(_))),
                "{s:?}: no SegIdx row for block {n}"
            );
        }
        let payload = store.segment_frame(s, m.head_number).unwrap().unwrap();
        let framed = xone_db::segments::frame(m.head_number, &payload).len() as u64;
        let e = xone_db::segments::entry(&m, s);
        assert_eq!(
            store.segs().read(s, m.head_number, e.len - framed).unwrap(),
            payload,
            "{s:?}: the head frame does not end at the manifest length"
        );
    }
}
