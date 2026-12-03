#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Scheduled snapshots on the committed Apothem vectors. Two intervals give two files that
//! `import_datadir` accepts, and retention then deletes only the oldest one. An export that is held
//! in the middle of writing does not stop block import, on memory state and on disk state, and the
//! file it then finishes still imports.

mod common;

use std::{
    io::Write,
    path::Path,
    sync::mpsc::{channel, Receiver, Sender},
    time::{Duration, Instant},
};

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_net::eth::Block as WireBlock;
use xone_node::{
    services::core::{now, Core, Opts},
    snapshot::{export_running, import_datadir},
    snapshot_schedule::{tick, Schedule},
};

const DAY: u64 = 86_400;

fn open(dir: &Path, disk: bool) -> Core {
    let net = Network::Apothem;
    Core::open_opts(
        net.spec(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        100,
        Opts {
            disk_state: disk,
            retention: 100,
            ..Opts::default()
        },
    )
    .unwrap()
}

fn import(core: &Core, blocks: &[WireBlock], from: usize, to: usize) {
    for b in &blocks[from..=to] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
}

/// Install `snap` into a fresh datadir with a pin on its block; the anchor root must be the header's.
fn installs(snap: &Path, blocks: &[WireBlock], at: u64, tag: &str) {
    let dd = scratch(tag);
    let pins = dd.with_extension("pins");
    std::fs::write(
        &pins,
        format!("{at} {}\n", blocks[at as usize].header.hash()),
    )
    .unwrap();
    let done = import_datadir(
        &Network::Apothem.spec(),
        &dd,
        snap,
        Some(&pins),
        now(),
        7 * DAY,
        None,
    )
    .unwrap();
    assert_eq!(
        done.anchor.state_root,
        blocks[at as usize].header.state_root
    );
    let _ = std::fs::remove_dir_all(&dd);
    let _ = std::fs::remove_file(&pins);
}

#[test]
fn two_intervals_give_two_importable_files_and_retention_drops_the_oldest() {
    let blocks = vectors(200);
    let dir = scratch("snapsched");
    let core = open(&dir, false);
    import(&core, &blocks, 1, 120);
    let s = Schedule {
        interval: 50,
        dir: dir.join("snaps"),
        keep: 2,
        chain_id: core.spec.chain_id,
    };
    let first = tick(&core, &s, now()).unwrap().expect("first snapshot");
    assert_eq!(first.block, 119, "V1: the highest sealed block");
    assert!(tick(&core, &s, now()).unwrap().is_none(), "not due yet");
    import(&core, &blocks, 121, 169);
    assert!(tick(&core, &s, now()).unwrap().is_none(), "49 blocks on");
    import(&core, &blocks, 170, 175);
    let second = tick(&core, &s, now()).unwrap().expect("second snapshot");
    assert_eq!(second.block, 174);
    assert!(second.deleted.is_empty());
    let m: serde_json::Value =
        serde_json::from_slice(&std::fs::read(second.path.with_extension("snap.json")).unwrap())
            .unwrap();
    assert_eq!(m["block"], 174);
    assert_eq!(m["bytes"], second.bytes);
    assert_eq!(m["sha256"], second.sha256);
    installs(&first.path, &blocks, 119, "snapsched-i1");
    installs(&second.path, &blocks, 174, "snapsched-i2");

    // keep 1: the next snapshot deletes both older files, newest kept
    import(&core, &blocks, 176, 200);
    let s1 = Schedule {
        keep: 1,
        interval: 20,
        ..s
    };
    let third = tick(&core, &s1, now())
        .unwrap_or_else(|e| panic!("{e}"))
        .expect("third snapshot");
    assert_eq!(third.deleted, [first.path.clone(), second.path.clone()]);
    assert!(third.path.exists());
    assert_eq!(s1.existing().len(), 1);
    drop(core);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A writer that signals its first write and then waits until it is released.
struct Gate {
    out: std::fs::File,
    started: Option<Sender<()>>,
    release: Receiver<()>,
}

impl Write for Gate {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(tx) = self.started.take() {
            tx.send(()).unwrap();
            self.release.recv().unwrap();
        }
        self.out.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

fn held_export_does_not_stop_import(tag: &str, disk: bool) {
    let blocks = vectors(160);
    let dir = scratch(tag);
    let core = open(&dir, disk);
    import(&core, &blocks, 1, 125);
    // an anchor below the head. Memory state: its rows are copied under the lock, then the lock
    // is let go. Disk state: one read view, the head tables with the newer changesets.
    let at = 120;
    let snap = dir.join("held.snap");
    let (started_tx, started) = channel();
    let (release_tx, release) = channel();
    std::thread::scope(|sc| {
        let core = &core;
        let snap = &snap;
        let h = sc.spawn(move || {
            let mut g = Gate {
                out: std::fs::File::create(snap).unwrap(),
                started: Some(started_tx),
                release,
            };
            export_running(core, at, &mut g, now(), DAY)
        });
        if started.recv_timeout(Duration::from_secs(60)).is_err() {
            panic!("export ended before writing: {:?}", h.join().unwrap());
        }
        // the export is in the middle of writing: blocks still import
        let t = Instant::now();
        import(core, &blocks, 126, 160);
        assert!(t.elapsed() < Duration::from_secs(60), "import stalled");
        assert_eq!(core.head().0, 160);
        release_tx.send(()).unwrap();
        let done = h.join().unwrap().unwrap();
        assert_eq!(done.at, at);
        assert_eq!(done.state_root, blocks[at as usize].header.state_root);
    });
    installs(&snap, &blocks, at, &format!("{tag}-i"));
    drop(core);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_held_export_does_not_stop_import_on_memory_state() {
    held_export_does_not_stop_import("snapheld-mem", false);
}

/// a disk-state export at an anchor below the head finishes while blocks import, and it
/// installs with the anchor root of its header.
#[test]
fn a_held_export_below_the_head_does_not_stop_import_on_disk_state() {
    held_export_does_not_stop_import("snapheld-disk", true);
}

/// Disk state: the detached view keeps reading the state of the head it opened at while the
/// import commits 35 more blocks, and holds no lock while it does.
#[test]
fn a_detached_view_on_disk_state_keeps_its_version_while_blocks_commit() {
    use xone_sync::bootstrap::export::Source;
    let blocks = vectors(160);
    let dir = scratch("snapview-disk");
    let core = open(&dir, true);
    import(&core, &blocks, 1, 125);
    let view = core.store_reader().detached_export(None).unwrap();
    assert_eq!(view.head().0, 125);
    let h125 = blocks[125].header.hash();
    let mut before = 0usize;
    view.walk_hashed_accounts(h125, &mut |_, _| before += 1)
        .unwrap();
    let t = Instant::now();
    import(&core, &blocks, 126, 160);
    assert!(t.elapsed() < Duration::from_secs(60), "import stalled");
    assert_eq!(core.head().0, 160);
    assert_eq!(view.head().0, 125, "the view keeps its version");
    assert_eq!(
        view.state_root_of_block(h125).unwrap(),
        blocks[125].header.state_root
    );
    let mut after = 0usize;
    view.walk_hashed_accounts(h125, &mut |_, _| after += 1)
        .unwrap();
    assert_eq!(before, after);
    assert_eq!(
        view.header(h125).map(|h| h.number),
        Some(125),
        "headers through the segments"
    );
    assert!(view.body_receipts(h125).is_some());
    drop(view);
    drop(core);
    let _ = std::fs::remove_dir_all(&dir);
}

/// on disk state the root of a canonical block below the head comes from the head tables
/// and the changesets of the newer blocks, and matches its header for every block in the window.
#[test]
fn disk_state_root_of_a_block_below_the_head_matches_its_header() {
    use xone_sync::bootstrap::export::Source;
    let blocks = vectors(125);
    let dir = scratch("disk-root-below-head");
    let core = open(&dir, true);
    import(&core, &blocks, 1, 125);
    let view = core.store_reader().detached_export(None).unwrap();
    // blocks 121 and 122 change the state, so a root below 121 differs from the head root
    assert_ne!(blocks[120].header.state_root, blocks[125].header.state_root);
    for (n, b) in blocks.iter().enumerate().take(126).skip(26) {
        assert_eq!(
            view.state_root_of_block(b.header.hash()).unwrap(),
            b.header.state_root,
            "state root of block {n}"
        );
    }
    let (mut at120, mut at125) = (0usize, 0usize);
    view.walk_hashed_accounts(blocks[120].header.hash(), &mut |_, _| at120 += 1)
        .unwrap();
    view.walk_hashed_accounts(blocks[125].header.hash(), &mut |_, _| at125 += 1)
        .unwrap();
    assert!(at120 > 0 && at125 > 0);
    drop(view);
    drop(core);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn disk_state_checkpoint_and_reopen_omit_codes_and_export_from_store() {
    use xone_node::services::store::load_ckpt;
    let blocks = vectors(125);
    let dir = scratch("disk-ckpt-codes");
    let core = open(&dir, true);
    import(&core, &blocks, 1, 120);
    core.checkpoint().unwrap();
    assert!(
        core.hist.read().codes.is_empty(),
        "disk-state node must not keep deployed/genesis codes in HistInner"
    );
    let ck = load_ckpt(&dir.join("xone"), u64::MAX, |_| true).unwrap();
    assert!(
        ck.codes.is_empty(),
        "disk-state checkpoint must not serialize Bytecodes rows"
    );
    let genesis_code_hashes: Vec<_> = Network::Apothem
        .genesis()
        .unwrap()
        .alloc
        .values()
        .filter(|a| !a.code.is_empty())
        .map(|a| alloy_primitives::keccak256(&a.code))
        .collect();
    assert!(!genesis_code_hashes.is_empty());
    drop(core);

    let reopened = open(&dir, true);
    assert!(reopened.hist.read().codes.is_empty());
    for h in genesis_code_hashes {
        assert!(
            reopened.code(h).is_some(),
            "reopened disk-state node must resolve code {h} from MDBX"
        );
    }
    import(&reopened, &blocks, 121, 125);
    assert!(reopened.hist.read().codes.is_empty());
    let snap = dir.join("disk-export.snap");
    let mut f = std::fs::File::create(&snap).unwrap();
    let exported = export_running(&reopened, 124, &mut f, now(), DAY).unwrap();
    assert!(exported.codes > 0);
    drop(f);
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A manifest that cannot be written leaves no `.snap`, so the next tick retries.
#[test]
fn a_failed_manifest_write_leaves_no_snapshot_and_the_next_tick_retries() {
    let blocks = vectors(125);
    let dir = scratch("snapsched-manifest");
    let core = open(&dir, false);
    import(&core, &blocks, 1, 120);
    let s = Schedule {
        interval: 50,
        dir: dir.join("snaps"),
        keep: 2,
        chain_id: core.spec.chain_id,
    };
    let manifest = s.dir.join(format!("xone-{}-119.snap.json", s.chain_id));
    std::fs::create_dir_all(&manifest).unwrap();
    assert!(tick(&core, &s, now()).is_err());
    let left: Vec<_> = std::fs::read_dir(&s.dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, [manifest.file_name().unwrap()], "only the blocker");
    std::fs::remove_dir(&manifest).unwrap();
    let w = tick(&core, &s, now()).unwrap().expect("retried");
    assert_eq!(w.block, 119);
    assert!(manifest.is_file());
    drop(core);
    let _ = std::fs::remove_dir_all(&dir);
}
