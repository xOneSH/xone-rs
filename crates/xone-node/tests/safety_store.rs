#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Fault tests of the signer safety file (ADR-010 section 4, `tests/signer/PLAN.md` SK03, SK04, SK07, SK11):
//! a kill -9 in the middle of a write loop, a torn and a damaged slot, and the rule that a chain-side
//! operation (unwind, restart, restore of the chain files) never changes the safety directory (REV-S2).

mod common;

use std::{
    io::{BufRead, BufReader, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_db::safety::{SafetyStore, StoreError};
use xone_node::services::{
    core::{now, Core},
    safety_file::FileSafety,
};

const SLOT: u64 = 1024;
const CHILD: &str = "XONE_SAFETY_TEST_CHILD";

/// Every file of a directory with its bytes, sorted by name.
fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

fn record(i: u64) -> Vec<u8> {
    format!("record-{i:08}").into_bytes()
}

/// The writer of the kill test. It runs only in the child process: it persists record after record and
/// prints `ack <i>` after each `persist_intent` returned, until the parent kills it.
#[test]
fn child_writer() {
    let Ok(dir) = std::env::var(CHILD) else {
        return;
    };
    let mut s = FileSafety::open(Path::new(&dir)).unwrap();
    assert_eq!(s.load().unwrap(), None);
    let out = std::io::stdout();
    for i in 1..=u64::MAX {
        s.persist_intent(b"intent", &record(i)).unwrap();
        writeln!(out.lock(), "ack {i}").unwrap();
        out.lock().flush().unwrap();
    }
}

/// SK07 and SK11 with a real process: after kill -9 the loaded record is the last acknowledged one or the
/// next one (written, ack not seen); never an older one. The dead process no longer holds the lock.
#[test]
fn kill_9_in_a_write_loop_loses_no_acknowledged_record() {
    let base = scratch("safety-kill");
    for round in 0..5u64 {
        let dir = base.join(format!("r{round}")).join("safety");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["child_writer", "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD, &dir)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // while it runs, a second process on the directory is refused (SK11)
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut last = 0u64;
        let mut seen = 0;
        while seen < 20 + round {
            let l = lines.next().unwrap().unwrap();
            if let Some(n) = l.strip_prefix("ack ") {
                last = n.parse().unwrap();
                seen += 1;
                if seen == 1 {
                    assert!(
                        FileSafety::open(&dir).is_err(),
                        "a second holder is refused"
                    );
                }
            }
        }
        child.kill().unwrap(); // SIGKILL
        child.wait().unwrap();
        // the child kept writing until the kill: acks already in the pipe count as acknowledged
        for l in lines.map_while(Result::ok) {
            if let Some(n) = l.strip_prefix("ack ") {
                last = n.parse().unwrap();
            }
        }
        let mut s = FileSafety::open(&dir).unwrap();
        let got = s.load().unwrap().unwrap().record;
        let n: u64 = String::from_utf8(got).unwrap()["record-".len()..]
            .parse()
            .unwrap();
        assert!(
            n == last || n == last + 1,
            "acknowledged {last}, loaded {n}"
        );
    }
}

/// SK03 and SK04: a slot cut at the 512-byte mark fails its checksum and the other slot answers; with both
/// slots damaged the file is `Corrupt`, is never reset, and a unit open refuses it.
#[test]
fn torn_and_damaged_slots_fall_back_or_refuse_and_never_reset() {
    let dir = scratch("safety-torn").join("safety");
    let mut s = FileSafety::open(&dir).unwrap();
    for i in 1..=3 {
        s.persist_intent(b"i", &record(i)).unwrap();
    }
    drop(s);
    let path = dir.join("safety.rec");
    // record 3 is in slot 0 (1 -> 0, 2 -> 1, 3 -> 0): a write that stopped inside the frame
    let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.write_all_at(&[0u8; 16], 20).unwrap();
    drop(f);
    let mut s = FileSafety::open(&dir).unwrap();
    assert_eq!(s.load().unwrap().unwrap().record, record(2));
    drop(s);
    // damage the other slot as well
    let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.write_all_at(&[0xAB; 64], SLOT + 3).unwrap();
    drop(f);
    let before = std::fs::read(&path).unwrap();
    let mut s = FileSafety::open(&dir).unwrap();
    assert_eq!(s.load(), Err(StoreError::Corrupt));
    drop(s);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "a corrupt file is never reset"
    );
    // the unit refuses it too
    let key = xone_signer::LocalSigner::generate().unwrap();
    let e = xone_consensus::unit::SafetyUnit::open_or_init(FileSafety::open(&dir).unwrap(), key, 0);
    assert!(e.is_err());
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "refused, not re-initialised"
    );
}

/// REV-S2: unwind, restart and a restore of the chain files leave `xone/safety/` byte-identical.
#[test]
fn chain_side_operations_leave_the_safety_directory_byte_identical() {
    let dir = scratch("safety-chain");
    let blocks = vectors(12);
    let chain = dir.join("xone");
    let safety = chain.join("safety");
    let open = || {
        Core::open(
            Network::Apothem.spec(),
            &Network::Apothem.genesis().unwrap(),
            &chain,
            4,
        )
    };

    let core = open().unwrap();
    let mut s = FileSafety::open(&safety).unwrap();
    for i in 1..=4 {
        s.persist_intent(b"i", &record(i)).unwrap();
    }
    drop(s);
    let base = snapshot(&safety);
    for b in &blocks[1..=8] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    assert_eq!(snapshot(&safety), base, "import");
    // a copy of the chain files at block 8, for the restore below
    let backup = scratch("safety-chain-backup");
    copy_chain(&chain, &backup);
    for b in &blocks[9..=12] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    core.chain.set_head(5).unwrap();
    assert_eq!(core.head().0, 5);
    assert_eq!(snapshot(&safety), base, "set_head");
    drop(core);
    let core = open().unwrap();
    assert_eq!(snapshot(&safety), base, "restart");
    drop(core);
    // restore the older chain files over the live ones
    for e in std::fs::read_dir(&chain).unwrap() {
        let p = e.unwrap().path();
        if p != safety {
            if p.is_dir() {
                std::fs::remove_dir_all(&p).unwrap();
            } else {
                std::fs::remove_file(&p).unwrap();
            }
        }
    }
    copy_chain(&backup, &chain);
    let core = open().unwrap();
    assert_eq!(core.head().0, 8, "the restored chain is older");
    assert_eq!(snapshot(&safety), base, "restore");
    // the record is still readable and was never lowered
    drop(core);
    let mut s = FileSafety::open(&safety).unwrap();
    assert_eq!(s.load().unwrap().unwrap().record, record(4));
}

/// Copies everything in `from` except a `safety` directory into `to`.
fn copy_chain(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_name() == "safety" {
            continue;
        }
        let dst: PathBuf = to.join(e.file_name());
        if e.path().is_dir() {
            copy_chain(&e.path(), &dst);
        } else {
            std::fs::copy(e.path(), dst).unwrap();
        }
    }
}

/// SK08: with a producer history on disk, a missing `safety.rec` is refused, not created; a first start
/// (no history) creates it; an existing record opens either way.
#[test]
fn a_missing_record_with_a_producer_history_is_refused() {
    let dir = scratch("sk08").join("safety");
    assert!(matches!(
        FileSafety::open_checked(&dir, true),
        Err(StoreError::Missing)
    ));
    assert!(
        !dir.join("safety.rec").exists(),
        "the refusal created a file"
    );
    let mut s = FileSafety::open_checked(&dir, false).unwrap();
    assert_eq!(s.load().unwrap(), None);
    s.persist_intent(b"i", b"r").unwrap();
    drop(s);
    let mut s = FileSafety::open_checked(&dir, true).unwrap();
    assert_eq!(s.load().unwrap().map(|l| l.record), Some(b"r".to_vec()));
}

// P4: through the real chain store and the real record file, the highest round the unit signed
// (a V2 round, or a V1 height: the seal sightings of our own key) never goes down, whatever happens on the
// chain side: import, SetHead, restart, restore of older chain files, and a record that is lost and put back.
// A lost record is refused at open, never made again at 0, and a round at or below the signed one is refused.
mod highest_round {
    use super::*;
    use alloy_primitives::B256;
    use proptest::prelude::*;
    use std::sync::OnceLock;
    use xone_consensus::{
        unit::{SafetyUnit, Sealer},
        v2::safety::{Intent, Kind},
    };
    use xone_signer::LocalSigner;

    const KINDS: [Kind; 3] = [Kind::Vote, Kind::Propose, Kind::SealV1];
    const N: usize = 12;

    fn open_core(chain: &Path) -> Core {
        Core::open(
            Network::Apothem.spec(),
            &Network::Apothem.genesis().unwrap(),
            chain,
            4,
        )
        .unwrap()
    }

    fn open_unit(
        safety: &Path,
        history: bool,
    ) -> Result<SafetyUnit<FileSafety, LocalSigner>, StoreError> {
        let store = FileSafety::open_checked(safety, history)?;
        let key = LocalSigner::from_dev_seed("p4-highest").unwrap();
        Ok(SafetyUnit::open_or_init(store, key, 0).unwrap())
    }

    fn blocks() -> &'static Vec<xone_net::eth::Block> {
        static B: OnceLock<Vec<xone_net::eth::Block>> = OnceLock::new();
        B.get_or_init(|| vectors(N))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]
        #[test]
        fn never_goes_down_across_sethead_restart_and_stale_restore(
            ops in proptest::collection::vec((0u8..8, 0u8..3, 1u64..40), 1..16),
        ) {
            let dir = scratch("p4-highest");
            let chain = dir.join("xone");
            let safety = chain.join("safety");
            let backup = scratch("p4-highest-backup");
            let mut have_backup = false;
            let mut model = [0u64; 3];
            let mut core = Some(open_core(&chain));
            let mut unit = Some(open_unit(&safety, false).unwrap());
            let mut next = 1usize;
            let mut step = 0u8;
            for (op, ki, round) in ops {
                match op {
                    0..=2 => {
                        let kind = KINDS[usize::from(ki)];
                        let u = unit.as_mut().unwrap();
                        // a new digest every time: the same digest at the same round is a repeat, which is allowed
                        step += 1;
                        let digest = B256::repeat_byte(step);
                        let ok = u.sign(Intent::new(kind, round, digest)).is_ok();
                        prop_assert_eq!(ok, round > model[usize::from(ki)], "sign {:?} {} over {}", kind, round, model[usize::from(ki)]);
                        if ok { model[usize::from(ki)] = round; }
                    }
                    3 => {
                        if let Some(b) = blocks().get(next) {
                            let (h, body) = parts(b);
                            if core.as_ref().unwrap().import(h, body, now()).is_ok() { next += 1; }
                        }
                    }
                    4 => {
                        // SetHead / unwind to a lower block (an unwind below the committed block is refused)
                        let to = round % (u64::try_from(next).unwrap());
                        let c = core.as_ref().unwrap();
                        if c.unwind_to(to).is_ok() { next = usize::try_from(to).unwrap() + 1; }
                    }
                    5 => {
                        drop(unit.take());
                        drop(core.take());
                        core = Some(open_core(&chain));
                        next = usize::try_from(core.as_ref().unwrap().head().0).unwrap() + 1;
                        unit = Some(open_unit(&safety, true).unwrap());
                    }
                    6 => {
                        // a copy of the chain files now, and a restore of an older copy over the live ones
                        if have_backup {
                            drop(unit.take());
                            drop(core.take());
                            for e in std::fs::read_dir(&chain).unwrap() {
                                let p = e.unwrap().path();
                                if p != safety {
                                    if p.is_dir() { std::fs::remove_dir_all(&p).unwrap(); } else { std::fs::remove_file(&p).unwrap(); }
                                }
                            }
                            copy_chain(&backup, &chain);
                            core = Some(open_core(&chain));
                            next = usize::try_from(core.as_ref().unwrap().head().0).unwrap() + 1;
                            unit = Some(open_unit(&safety, true).unwrap());
                        } else {
                            let _ = std::fs::remove_dir_all(&backup);
                            drop(core.take());
                            copy_chain(&chain, &backup);
                            core = Some(open_core(&chain));
                            have_backup = true;
                        }
                    }
                    _ => {
                        // the record is lost: refused at open (never made again at 0), then put back
                        drop(unit.take());
                        let f = safety.join("safety.rec");
                        let bytes = std::fs::read(&f).unwrap();
                        std::fs::remove_file(&f).unwrap();
                        prop_assert!(matches!(FileSafety::open_checked(&safety, true), Err(StoreError::Missing)));
                        std::fs::write(&f, b"").unwrap();
                        prop_assert!(matches!(FileSafety::open_checked(&safety, true), Err(StoreError::Missing)));
                        std::fs::write(&f, bytes).unwrap();
                        unit = Some(open_unit(&safety, true).unwrap());
                    }
                }
                let u = unit.as_ref().unwrap();
                for (j, kind) in KINDS.iter().enumerate() {
                    prop_assert!(u.signed_up_to(*kind) >= model[j], "{:?}: record at {} below signed {}", kind, u.signed_up_to(*kind), model[j]);
                }
            }
            drop((unit, core));
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::remove_dir_all(&backup);
        }
    }
}
