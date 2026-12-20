#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)]
//! P5: crash and unwind atomicity over random operation sequences. A seeded generator runs
//! {insert, set-head, freeze, prune, backfill, checkpoint} on `MdbxStore` over the in-memory disk, arms one fault (a kill
//! at any commit, unwind, prune or freeze point, an I/O probe, EIO or ENOSPC on the n-th write, a
//! failed fsync), and when the store dies takes a crash image (kill -9, power loss, lost, torn or
//! reordered writes). Every sequence ends with a restart, held to the model: the head is the head
//! before or after the operation that died and equals what the store published, its state is the
//! model state, the index links the head to the floor, every kept block reads back, no freeze
//! leftover or orphan is on disk, and importing the rest gives the original final state.
//!
//! `XONE_P5_SEQS` sets the number of sequences (default 500), `XONE_P5_SEED` the first seed.

mod support;
use support::{crash::*, *};
use xone_consensus::v2::commit::Link;
use xone_db::{
    fault::{Errno, MemDir, Pick},
    segments::{chunk_path, freeze::v2_path, freeze::v2_tmp_path, Probe},
    Durability, Segment,
};
use xone_fault::Scratch;
use xone_sync::{
    chain::ChainRead,
    store::{KillPoint, Record, Stage, Store, Unwound},
};

const TOP: u64 = 12;
const BPF: u64 = 4;

fn label(n: u64) -> String {
    if n == 0 {
        "s0".into()
    } else {
        format!("m{n}")
    }
}

fn env(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(d)
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Insert,
    SetHead(u64),
    Freeze(u64),
    Prune(u64),
    /// History below the header floor (needs a prune first), bodies and receipts with it.
    Backfill(u64),
    /// The `Senders` stage checkpoint (a stage that stores no rows) moves to this block.
    Checkpoint(u64),
    /// Insert the next block and commit it as the floor (a committed link on the block's commit).
    InsertCommit,
    /// Unwind to this block at the store, keeping the blocks above: refused below the committed floor.
    UnwindKeep(u64),
}

/// The records of blocks 1..=TOP, taken from one clean run (index `n - 1`).
fn records(p: &Parts) -> &'static [Record] {
    static R: std::sync::OnceLock<Vec<Record>> = std::sync::OnceLock::new();
    R.get_or_init(|| {
        let sc = Scratch::new("p5-rec");
        let c = p.chain(p.fresh_on(&sc, MemDir::new()));
        (1..=TOP)
            .map(|n| {
                c.insert(p.t.block(&label(n)), 0).unwrap();
                c.with_store(|s| s.record(c.head().1).unwrap())
            })
            .collect()
    })
}

#[derive(Clone, Debug)]
enum Arm {
    Point(&'static str, Probe, usize),
    Write(u64, Errno, bool),
    Sync(u64, Errno),
}

fn points() -> Vec<&'static str> {
    KillPoint::ALL
        .iter()
        .chain(&KillPoint::PRUNE)
        .map(|k| k.name())
        .chain(["K-freeze-1", "K-freeze-2", "K-freeze-3", "K-freeze-4"])
        .collect()
}

fn gen_arm(r: &mut Rng, pts: &[&'static str]) -> Arm {
    let errno = if r.below(2) == 0 {
        Errno::Eio
    } else {
        Errno::Enospc
    };
    match r.below(10) {
        // one in three kills is in a freeze (the last four points): few operations reach them
        0..=5 => Arm::Point(
            if r.below(3) == 0 {
                pts[pts.len() - 1 - r.below(4) as usize]
            } else {
                pts[r.below(pts.len() as u64) as usize]
            },
            Probe::Crash,
            r.below(3) as usize,
        ),
        6 => Arm::Point(pts[r.below(pts.len() as u64) as usize], Probe::Io, 0),
        7 | 8 => Arm::Write(1 + r.below(40), errno, r.below(2) == 0),
        _ => Arm::Sync(1 + r.below(12), errno),
    }
}

fn gen_pick(r: &mut Rng, pending: usize) -> Pick {
    let i = r.below(pending as u64 + 1) as usize;
    match r.below(7) {
        0 => Pick::Everything,
        1 => Pick::Nothing,
        2 => Pick::Prefix(i),
        3 => Pick::Only(i),
        4 => Pick::Except(i),
        5 => Pick::Torn {
            keep: i,
            grid: [1, 64, 512][r.below(3) as usize],
            seed: r.next(),
        },
        _ => Pick::Random { seed: r.next() },
    }
}

fn visits(dir: &MemDir, point: &str) -> usize {
    dir.visited().iter().filter(|v| **v == point).count()
}

fn run(p: &Parts, chain: &MChain, op: Op) -> Result<(), String> {
    let e = |e: &dyn std::fmt::Display| e.to_string();
    match op {
        Op::Insert => chain
            .insert(p.t.block(&label(chain.head().0 + 1)), 0)
            .map(|_| ())
            .map_err(|x| e(&x)),
        Op::SetHead(n) => chain.set_head(n).map_err(|x| e(&x)),
        Op::Freeze(n) => chain
            .with_store_mut(|s| s.freeze_below(n))
            .map(|_| ())
            .map_err(|x| e(&x)),
        Op::Prune(n) => chain.with_store_mut(|s| s.prune_to(n)).map_err(|x| e(&x)),
        Op::Backfill(k) => {
            let floor = chain.with_store(|s| s.manifest().unwrap().entries[0].first_block);
            let from = floor.saturating_sub(k);
            if from == floor {
                return Ok(());
            }
            let blocks: Vec<_> = (from..floor).map(|n| p.t.block(&label(n))).collect();
            let hs: Vec<_> = blocks.iter().map(|b| b.header.clone()).collect();
            let bodies: Vec<_> = (from..)
                .zip(&blocks)
                .map(|(n, b)| (n, b.body.clone()))
                .collect();
            let rec: Vec<_> = (from..floor).map(|n| (n, vec![])).collect();
            chain
                .with_store_mut(|s| s.backfill_history(&hs, &bodies, &rec))
                .map_err(|x| e(&x))
        }
        Op::Checkpoint(n) => chain
            .with_store_mut(|s| s.set_checkpoint(Stage::Senders, n))
            .map_err(|x| e(&x)),
        Op::InsertCommit => {
            let n = chain.head().0 + 1;
            let b = &p.t.block(&label(n));
            let link = Link {
                number: n,
                round: n,
                hash: b.hash(),
                parent: b.header.parent_hash,
            };
            let rec = &records(p)[n as usize - 1];
            chain
                .with_store_mut(|s| s.commit_block(rec, Some(link)))
                .map_err(|x| e(&x))
        }
        Op::UnwindKeep(n) => chain
            .with_store_mut(|s| s.unwind_to(n, Unwound::Keep))
            .map_err(|x| e(&x)),
    }
}

fn gen_op(r: &mut Rng, head: u64, floor: u64) -> Op {
    match r.below(18) {
        _ if head == 0 => Op::Insert,
        14 | 15 if head < TOP => Op::InsertCommit,
        16 | 17 => Op::UnwindKeep(head.saturating_sub(1 + r.below(3))),
        0..=4 if head < TOP => Op::Insert,
        5 | 6 => Op::SetHead(head.saturating_sub(1 + r.below(3))),
        7 | 8 => Op::Freeze(BPF * (1 + r.below(head / BPF + 1))),
        9 => Op::Prune(BPF * (1 + r.below(head / BPF + 1))),
        10 | 11 if floor > 0 => Op::Backfill(1 + r.below(BPF)),
        10 | 11 => Op::Prune(BPF * (1 + r.below(head / BPF + 1))),
        _ => Op::Checkpoint(r.below(head + 1)),
    }
}

/// The model checks on a restarted store.
fn held(p: &Parts, chain: &MChain, what: &str) {
    let (n, h) = chain.head();
    let l = label_of(&p.t, h);
    assert_eq!(l, label(n), "{what}: head {n} is not the main chain");
    assert_state_of(chain, &p.t, &l);
    chain.with_store(|s| {
        assert_eq!(s.durability(), Durability::Durable, "{what}");
        let m = s.manifest().expect("a manifest");
        let floor = m.entries[0].first_block;
        let r = chain.reader();
        // row 19: the committed floor survives the restart and is never above the head
        if let Some(c) = s.committed() {
            assert!(
                c.number <= n,
                "{what}: committed {} above head {n}",
                c.number
            );
            assert_eq!(
                r.canonical_hash(c.number),
                Some(c.hash),
                "{what}: committed floor off the chain"
            );
        }
        let mut child = h;
        let sr = s.reader();
        for k in (floor..=n).rev() {
            let expected = &p.t.blocks[&label(k)].block;
            let hash = expected.hash();
            assert_eq!(child, hash, "{what}: parent link at #{k}");
            assert_eq!(r.canonical_hash(k), Some(hash), "{what}: index at #{k}");
            let (header, body, _) = s
                .canonical_block(k)
                .unwrap_or_else(|e| panic!("{what}: reading block {k}: {e}"))
                .unwrap_or_else(|| panic!("{what}: block {k} missing"));
            assert_eq!(header.hash(), hash, "{what}: header at #{k}");
            assert_eq!(
                body.transactions, expected.body.transactions,
                "{what}: transactions at #{k}"
            );
            assert_eq!(
                sr.header(k).unwrap().map(|header| header.hash()),
                Some(hash),
                "{what}: store reader header at #{k}"
            );
            child = header.parent_hash;
        }
        assert_eq!(
            r.canonical_hash(n + 1),
            None,
            "{what}: a row above the head"
        );
        let dir = &s.segs().dir;
        for sg in Segment::ALL {
            for c in s.segs().chunks(sg).unwrap() {
                let (v1, v2) = (chunk_path(sg, c), v2_path(sg, c));
                assert!(
                    !(dir.exists(&v1) && dir.exists(&v2)),
                    "{what}: {v1} and its v2 both on disk"
                );
                assert!(!dir.exists(&v2_tmp_path(sg, c)), "{what}: orphan tmp {c}");
                assert!(
                    c >= xone_db::segments::chunk_of(floor, BPF),
                    "{what}: chunk {c} below the floor {floor}"
                );
            }
        }
        let scan = s.scan();
        assert_eq!(
            classify(&xone_db::reconcile(
                scan.generation,
                &scan.manifest,
                &scan.tails
            )),
            Row::Ready,
            "{what}: the restart left something to repair"
        );
    });
}

/// One sequence. Returns whether a fault fired.
fn sequence(p: &Parts, pts: &[&'static str], seed: u64) -> bool {
    let mut r = Rng(seed);
    let sc = Scratch::new("p5");
    let dir = MemDir::new();
    let chain = p.chain(p.fresh_on(&sc, dir.clone()));
    let len = 8 + r.below(10);
    let at = r.below(len.div_ceil(3));
    let arm = gen_arm(&mut r, pts);
    let mut ops = Vec::new();
    let mut armed: Option<(&'static str, usize, usize)> = None;
    let mut fired = false;
    for i in 0..len {
        let before = chain.head();
        let (fb, cb) = chain.with_store(|s| {
            (
                s.manifest().unwrap().entries[0].first_block,
                s.checkpoint(Stage::Senders),
            )
        });
        let op = gen_op(&mut r, before.0, fb);
        ops.push(op);
        if i == at {
            match arm.clone() {
                Arm::Point(pt, probe, skip) => {
                    armed = (probe == Probe::Crash).then(|| (pt, visits(&dir, pt), skip));
                    dir.arm(pt, probe, skip);
                }
                Arm::Write(n, e, sticky) => dir.fail_write(n, e, sticky),
                Arm::Sync(n, e) => dir.fail_sync(n, e),
            }
        }
        let res = run(p, &chain, op);
        let crashed = armed.is_some_and(|(pt, base, skip)| visits(&dir, pt) > base + skip);
        let dead = crashed || chain.with_store(|s| s.durability()) != Durability::Durable;
        let what = format!("seed {seed} ops {ops:?} arm {arm:?} at {at}");
        if dead {
            fired = true;
            assert!(res.is_err(), "{what}: a dead store reported success");
            let want = match op {
                Op::Insert | Op::InsertCommit => Some(label(before.0 + 1)),
                Op::SetHead(n) | Op::UnwindKeep(n) => (n < before.0).then(|| label(n)),
                _ => None,
            };
            let dead = take_any(chain.into_store());
            let pick = gen_pick(&mut r, dead.dir.pending());
            let what = format!("{what} {pick:?}");
            let (isc, img) = dead.image(pick);
            img.set_boot("boot-2"); // a crash image is a reboot: the same-boot refusal is kill.rs's
            let (_, res) = restart(p, &isc, img);
            let (c, _) = res.unwrap_or_else(|e| panic!("{what}: restart refused: {e}"));
            assert_eq!(c.head(), dead.published, "{what}: head after restart");
            let lh = label_of(&p.t, c.head().1);
            assert!(
                c.head() == before || want.as_deref() == Some(lh.as_str()),
                "{what}: head {lh} is neither side of the operation"
            );
            held(p, &c, &what);
            let (fa, ca) = c.with_store(|s| {
                (
                    s.manifest().unwrap().entries[0].first_block,
                    s.checkpoint(Stage::Senders),
                )
            });
            let floors = match op {
                Op::Prune(n) => vec![fb, n],
                Op::Backfill(k) => vec![fb, fb.saturating_sub(k)],
                _ => vec![fb],
            };
            assert!(floors.contains(&fa), "{what}: floor {fa} not in {floors:?}");
            let cps = match op {
                Op::Checkpoint(n) => vec![cb, n],
                // an unwind cuts the stage checkpoints to the new head
                Op::SetHead(n) | Op::UnwindKeep(n) => vec![cb, cb.min(n)],
                _ => vec![cb],
            };
            assert!(cps.contains(&ca), "{what}: checkpoint {ca} not in {cps:?}");
            reexecute(p, &c, &what);
            drop(isc);
            return fired;
        }
        match (&res, op) {
            (Ok(()), Op::UnwindKeep(n)) => {
                let c = chain.reader().committed();
                assert!(
                    c.is_none_or(|c| c.number <= n) && chain.head().0 == n,
                    "{what}: an unwind crossed the committed floor {c:?}"
                );
            }
            (Ok(()), Op::Insert | Op::InsertCommit) => {
                assert_eq!(chain.head().0, before.0 + 1, "{what}")
            }
            (Ok(()), Op::SetHead(n)) => assert_eq!(chain.head().0, n.min(before.0), "{what}"),
            (Ok(()), Op::Checkpoint(n)) => {
                assert_eq!(
                    chain.with_store(|s| s.checkpoint(Stage::Senders)),
                    n,
                    "{what}"
                )
            }
            (Err(_), _) => assert_eq!(chain.head(), before, "{what}: a refusal moved the head"),
            _ => {}
        }
        if res.is_err() && armed.is_none() && !matches!(arm, Arm::Point(..)) {
            dir.clear_faults(); // a recovered ENOSPC: the space is back
        }
        if i + 1 == len {
            dir.clear_faults();
            let what = format!("{what} clean restart");
            let dead = take_any(chain.into_store());
            let (isc, img) = dead.image(Pick::Nothing);
            let (_, res) = restart(p, &isc, img);
            let (c, _) = res.unwrap_or_else(|e| panic!("{what}: restart refused: {e}"));
            assert_eq!(c.head(), dead.published, "{what}: published head lost");
            held(p, &c, &what);
            reexecute(p, &c, &what);
            return fired;
        }
    }
    unreachable!()
}

/// Unwind then re-execute: a canonical block is known, and importing the rest gives the final state.
fn reexecute(p: &Parts, c: &MChain, what: &str) {
    let n = c.head().0;
    let floor = c.with_store(|s| s.manifest().unwrap().entries[0].first_block);
    for k in n.saturating_sub(2).max(floor).max(1)..=n {
        // A canonical block at or below the head is `Known`, whatever the header check says
        let out = c
            .insert(p.t.block(&label(k)), 0)
            .unwrap_or_else(|e| panic!("{what}: stored block {k} is not known: {e}"));
        assert_eq!(out, xone_sync::chain::Outcome::Known, "{what}: block {k}");
    }
    for k in n + 1..=TOP {
        c.insert(p.t.block(&label(k)), 0)
            .unwrap_or_else(|e| panic!("{what}: re-executing {k}: {e}"));
    }
    assert_eq!(
        c.with_store(|s| s.flat_root()),
        p.t.blocks[&label(TOP)].block.header.state_root,
        "{what}: state after re-execution"
    );
}

#[test]
fn random_sequences_with_one_fault_restart_to_a_model_prefix() {
    let labels: Vec<String> = (1..=TOP).map(label).collect();
    let mut p = Parts::new(true, 0, &labels, BPF);
    p.retention = 4;
    let pts = points();
    let (n, first) = (env("XONE_P5_SEQS", 500), env("XONE_P5_SEED", 1));
    let t = std::time::Instant::now();
    let fired = (first..first + n)
        .filter(|s| sequence(&p, &pts, *s))
        .count();
    println!(
        "P5: {n} sequences, {fired} with a fault that fired, {:?}",
        t.elapsed()
    );
    // the commit points that fired in every insert are fewer since the journal went
    assert!(fired * 3 > n as usize, "too few faults fired: {fired}/{n}");
}

/// Backfill below an anchor in a live head chunk, then insert `extra` more blocks, kill, reopen. With
/// `ceiling` set, the chunk files are cut by bytes (not on the block grid), so the blocks above the
/// anchor sit in chunks of their own. Every height from the floor to the head reads as the model.
fn live_head_model(ceiling: Option<u64>, extra: u64, seed: u64) {
    let labels: Vec<String> = (1..=TOP).map(label).collect();
    let p = Parts::new(true, 0, &labels, BPF);
    let mut rng = Rng(seed);
    for chunk in (0..TOP).step_by(BPF as usize) {
        for offset in 1..BPF {
            let anchor = chunk + offset;
            let floor = anchor - 1 - rng.below(offset);
            let top = (anchor + extra).min(TOP).max(anchor + 1);
            let seed = &p.t.blocks[&label(anchor)];
            let scratch = Scratch::new("p5-live-backfill");
            let mut config = xone_fault::cfg(p.retention, p.bpf);
            if let Some(c) = ceiling {
                config.max_chunk_bytes = c;
            }
            let store = xone_fault::anchored(
                &scratch,
                MemDir::new(),
                seed.block.header.clone(),
                seed.flat.clone(),
                config,
            );
            let chain = p.chain(store);
            for _ in anchor..top {
                run(&p, &chain, Op::Insert).unwrap();
            }
            run(&p, &chain, Op::Backfill(anchor - floor)).unwrap();
            let (image_scratch, image) = take_any(chain.into_store()).image(Pick::Nothing);
            let (_, reopened) = restart(&p, &image_scratch, image);
            let (chain, _) = reopened.unwrap();
            assert_eq!(chain.head(), (top, p.t.hash(&label(top))));
            assert_state_of(&chain, &p.t, &label(top));
            chain.with_store(|store| {
                assert_eq!(store.manifest().unwrap().entries[0].first_block, floor);
                for height in floor..=top {
                    let what = format!(
                        "ceiling {ceiling:?}, anchor {anchor}, floor {floor}, height {height}"
                    );
                    assert_eq!(
                        store
                            .canonical_header(height)
                            .unwrap()
                            .map(|header| header.hash()),
                        Some(p.t.hash(&label(height))),
                        "{what}"
                    );
                    if height < anchor {
                        let (_, body, _) = store.canonical_block(height).unwrap().expect(&what);
                        assert_eq!(
                            body.transactions,
                            p.t.blocks[&label(height)].block.body.transactions,
                            "{what}"
                        );
                    }
                }
            });
        }
    }
}

/// The header check of the real chain wants the parent at the tip, so a block that is
/// stored already must be known before that check. Random head heights, then every stored block in
/// random order: each is `Known` and the head does not move.
#[test]
fn a_stored_block_imported_again_is_known_before_the_header_check() {
    use xone_consensus::verify::HeaderError;
    type Tip =
        fn(&dyn ChainRead, &xone_db::Header, &xone_db::Header, u64) -> Result<(), HeaderError>;
    fn tip_only(
        chain: &dyn ChainRead,
        _: &xone_db::Header,
        parent: &xone_db::Header,
        _: u64,
    ) -> Result<(), HeaderError> {
        if chain.canonical_hash(parent.number) == Some(parent.hash())
            && chain.canonical_hash(parent.number + 1).is_none()
        {
            Ok(())
        } else {
            Err(HeaderError::Genesis)
        }
    }
    let labels: Vec<String> = (1..=TOP).map(label).collect();
    let p = Parts::new(true, 0, &labels, BPF);
    for seed in 0..40u64 {
        let mut r = Rng(3662 + seed);
        let sc = Scratch::new("p5-known");
        let chain = xone_sync::chain::Chain::new(
            p.spec.clone(),
            p.fresh(&sc),
            p.exec.clone(),
            tip_only as Tip,
        );
        let top = 1 + r.below(TOP);
        for n in 1..=top {
            chain.insert(p.t.block(&label(n)), 0).unwrap();
        }
        let head = chain.head();
        for _ in 0..6 {
            let n = 1 + r.below(top);
            let out = chain.insert(p.t.block(&label(n)), 0);
            let what = format!("seed {seed} top {top} block {n}");
            assert_eq!(
                out.as_ref().ok(),
                Some(&xone_sync::chain::Outcome::Known),
                "{what}: {out:?}"
            );
            assert_eq!(chain.head(), head, "{what}");
        }
    }
}

/// A compacted copy of a database of any page size, holding random rows in
/// random tables, reopens with the source's page size and reads every row of the model. The source
/// is compacted both by path and from a read transaction.
#[test]
fn a_compacted_copy_of_random_rows_keeps_the_page_size_and_the_model() {
    use std::collections::BTreeMap;
    use xone_db::mdbx::{compact, compact_from, Env, Geometry, T};
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    let tables = [T::Meta, T::Bytecodes];
    for seed in 0..24u64 {
        let mut r = Rng(3609 + seed);
        let page = 4096usize << r.below(5);
        let g = Geometry {
            max_size: 64 << 20,
            growth_step: 1 << 20,
            page_size: Some(page),
        };
        let sc = Scratch::new("p5-compact");
        let src = sc.path().join("src");
        let mut model: BTreeMap<(usize, Vec<u8>), Vec<u8>> = BTreeMap::new();
        {
            let env = Env::open_geometry(&src, &names, true, g).unwrap();
            let w = env.write().unwrap();
            for _ in 0..1 + r.below(40) {
                let t = r.below(2) as usize;
                let key = r.next().to_be_bytes().to_vec();
                let val = vec![r.next() as u8; r.below(300) as usize];
                w.put(tables[t], &key, &val).unwrap();
                model.insert((t, key), val);
            }
            w.commit().unwrap();
        }
        let by_path = sc.path().join("by-path");
        let from_tx = sc.path().join("from-tx");
        let what = format!("seed {seed} page {page}");
        assert_eq!(
            compact(&src, &by_path).unwrap(),
            model.len() as u64,
            "{what}"
        );
        {
            let env = Env::open_read_only(&src).unwrap();
            compact_from(&env.read().unwrap(), &from_tx).unwrap();
        }
        for d in [&by_path, &from_tx] {
            assert_eq!(g.check_existing(d), Ok(()), "{what}: geometry of {d:?}");
            let env = Env::open_read_only(d).unwrap();
            assert_eq!(env.page_size().unwrap(), page, "{what}");
            let rd = env.read().unwrap();
            for ((t, k), v) in &model {
                assert_eq!(rd.get(tables[*t], k).unwrap().as_ref(), Some(v), "{what}");
            }
        }
    }
}

#[test]
fn live_head_backfill_preserves_the_model_after_reopen() {
    live_head_model(None, 1, 4627);
}

/// A byte-cut chunk above the rewritten one keeps its `SegIdx` offsets (the shift stopped
/// at the block grid, not at the real chunk).
#[test]
fn live_head_backfill_across_byte_cuts_preserves_the_model_after_reopen() {
    let mut rng = Rng(3383);
    for _ in 0..4 {
        live_head_model(Some(1 + rng.below(1600)), 1 + rng.below(3), rng.next());
    }
    live_head_model(Some(1), 3, 1);
}

/// A backfill into a live head chunk, with the n-th fsync of the operation failing and the
/// disk then crashing under a random pick. Whatever fsync it is, the reopened store reads every
/// height from its floor (the old floor or the backfilled one) to the head as the model, so a
/// committed manifest never meets a chunk file that was not rewritten.
#[test]
fn a_failed_fsync_inside_a_live_head_backfill_reopens_to_the_model() {
    let labels: Vec<String> = (1..=TOP).map(label).collect();
    let p = Parts::new(true, 0, &labels, BPF);
    let mut rng = Rng(3377);
    for anchor in [2, 3, 6, 7, 10, 11] {
        let floor = anchor - 1 - rng.below(anchor % BPF);
        let seed = &p.t.blocks[&label(anchor)];
        for nth in 1..=8u64 {
            for pick in [
                Pick::Nothing,
                Pick::Everything,
                Pick::Random { seed: rng.next() },
            ] {
                let scratch = Scratch::new("p5-fsync-backfill");
                let dir = MemDir::new();
                let store = xone_fault::anchored(
                    &scratch,
                    dir.clone(),
                    seed.block.header.clone(),
                    seed.flat.clone(),
                    xone_fault::cfg(p.retention, p.bpf),
                );
                let chain = p.chain(store);
                run(&p, &chain, Op::Insert).unwrap();
                dir.fail_sync(nth, Errno::Eio);
                let res = run(&p, &chain, Op::Backfill(anchor - floor));
                dir.clear_faults();
                let what = format!("anchor {anchor} floor {floor} fsync {nth} {pick:?} {res:?}");
                let dead = take_any(chain.into_store());
                let (isc, img) = dead.image(pick);
                img.set_boot("boot-2");
                let (_, reopened) = restart(&p, &isc, img);
                let (c, _) = reopened.unwrap_or_else(|e| panic!("{what}: restart refused: {e}"));
                c.with_store(|s| {
                    let first = s.manifest().unwrap().entries[0].first_block;
                    assert!(first == anchor || first == floor, "{what}: floor {first}");
                    for h in first..=anchor + 1 {
                        assert_eq!(
                            s.canonical_header(h).unwrap().map(|x| x.hash()),
                            Some(p.t.hash(&label(h))),
                            "{what}: header {h}"
                        );
                    }
                });
            }
        }
    }
}

/// A backfill whose bodies do not end at the body floor writes none of them. The body floor
/// stays and no `SegIdx` row names a body below it, while the headers are lowered and read back.
#[test]
fn a_backfill_with_a_gap_in_its_bodies_leaves_no_body_row_below_the_floor() {
    let labels: Vec<String> = (1..=TOP).map(label).collect();
    let p = Parts::new(true, 0, &labels, BPF);
    let mut rng = Rng(3394);
    for anchor in 2..TOP {
        let floor = 1 + rng.below(anchor - 1);
        let seed = &p.t.blocks[&label(anchor)];
        let scratch = Scratch::new("p5-body-gap");
        let store = xone_fault::anchored(
            &scratch,
            MemDir::new(),
            seed.block.header.clone(),
            seed.flat.clone(),
            xone_fault::cfg(p.retention, p.bpf),
        );
        let chain = p.chain(store);
        let blocks: Vec<_> = (floor..anchor).map(|n| p.t.block(&label(n))).collect();
        let headers: Vec<_> = blocks.iter().map(|b| b.header.clone()).collect();
        // the body of the block just below the floor is missing, so the bodies cannot lower the floor
        let bodies: Vec<_> = (floor..anchor - 1)
            .zip(&blocks)
            .map(|(n, b)| (n, b.body.clone()))
            .collect();
        chain
            .with_store_mut(|s| s.backfill_history(&headers, &bodies, &[]))
            .unwrap();
        let (image_scratch, image) = take_any(chain.into_store()).image(Pick::Nothing);
        let (_, reopened) = restart(&p, &image_scratch, image);
        let (chain, _) = reopened.unwrap();
        chain.with_store(|s| {
            let m = s.manifest().unwrap();
            let what = format!("anchor {anchor}, floor {floor}");
            assert_eq!(m.entries[0].first_block, floor, "{what}");
            let body_floor = m.entries[1].first_block;
            assert!(body_floor >= anchor - 1, "{what}: body floor {body_floor}");
            for height in floor..body_floor {
                let mut key = vec![Segment::Bodies.id()];
                key.extend_from_slice(&height.to_be_bytes());
                assert_eq!(
                    s.raw_get(xone_db::mdbx::T::SegIdx, &key).unwrap(),
                    None,
                    "{what}: a body row at {height} below the floor"
                );
            }
        });
    }
}

/// An unwind transaction that finds the map full after the disk state went back to the
/// target (kill point U3a, probe `Full`). For every head and unwind depth, the store stops (a next
/// insert is refused), and a restart reopens at the old head with the model state.
#[test]
fn a_full_map_inside_a_disk_state_unwind_never_leaves_the_head_reading_the_wrong_state() {
    let labels: Vec<String> = (1..=TOP).map(label).collect();
    let p = Parts::new(true, 0, &labels, BPF);
    let config = || {
        let mut c = xone_fault::cfg(p.retention, p.bpf);
        c.disk_state = true;
        c
    };
    for head in 2..TOP {
        for depth in 1..head.min(4) {
            let sc = Scratch::new("p5-full-unwind");
            let dir = MemDir::new();
            let g = &p.t.blocks["s0"];
            let store = xone_fault::anchored(
                &sc,
                dir.clone(),
                g.block.header.clone(),
                Default::default(),
                config(),
            );
            let chain = p.chain(store);
            for _ in 0..head {
                run(&p, &chain, Op::Insert).unwrap();
            }
            let what = format!("head {head}, unwind by {depth}");
            dir.arm("U3a", Probe::Full, 0);
            let res = run(&p, &chain, Op::UnwindKeep(head - depth));
            assert!(res.is_err(), "{what}: the unwind did not fail");
            assert_eq!(chain.head().0, head, "{what}: a refusal moved the head");
            // the caches are at the target while the tables are at the head: the store must refuse
            // more work, not run the next block on the unwound state
            assert!(
                run(&p, &chain, Op::Insert).is_err(),
                "{what}: the store went on after a lost unwind"
            );
            let (isc, img) = take_any(chain.into_store()).image(Pick::Nothing);
            img.set_boot("boot-2");
            let store =
                xone_sync::mdbx::MdbxStore::open(&isc.path().join("chain.mdbx"), img, config())
                    .unwrap_or_else(|e| panic!("{what}: open: {e}"));
            let (chain, _) = xone_sync::chain::Chain::open(
                p.spec.clone(),
                store,
                p.exec.clone(),
                accept as Accept,
            )
            .unwrap_or_else(|e| panic!("{what}: restart refused: {e}"));
            assert_eq!(chain.head().0, head, "{what}: head after restart");
            assert_state_of(&chain, &p.t, &label(head));
        }
    }
}

/// The shrunk case the property found: an unwind into a frozen chunk was applied, and the restart
/// refused the datadir with `SegmentMissing(Headers)`. It is refused now and the datadir reopens.
#[test]
fn an_unwind_into_a_frozen_chunk_is_refused_and_the_datadir_reopens() {
    let labels: Vec<String> = (1..=TOP).map(label).collect();
    let mut p = Parts::new(true, 0, &labels, BPF);
    p.retention = 4;
    let sc = Scratch::new("p5-frozen");
    let chain = p.chain(p.fresh_on(&sc, MemDir::new()));
    for op in [Op::Insert; 5].into_iter().chain([Op::Freeze(4)]) {
        run(&p, &chain, op).unwrap();
    }
    assert!(run(&p, &chain, Op::SetHead(2)).is_err());
    assert_eq!(chain.head().0, 5);
    let dead = take_any(chain.into_store());
    let (isc, img) = dead.image(Pick::Nothing);
    let (_, res) = restart(&p, &isc, img);
    let (c, _) = res.unwrap_or_else(|e| panic!("restart refused: {e}"));
    held(&p, &c, "frozen unwind");
    reexecute(&p, &c, "frozen unwind");
}

/// Up to three crashes in a row on one datadir: each restart is held to the model, and the next
/// operations run on the restarted store, so a restart that leaves a half state a later operation
/// trips over is caught. `XONE_P5_CHAINS` sets the number of chains (default 150).
fn crash_chain(p: &Parts, pts: &[&'static str], seed: u64) -> usize {
    let mut r = Rng(seed);
    let sc = Scratch::new("p5c");
    let mut dir = MemDir::new();
    let mut chain = p.chain(p.fresh_on(&sc, dir.clone()));
    let mut keep = vec![];
    let mut crashes = 0;
    for round in 0..3 {
        let arm = gen_arm(&mut r, pts);
        let len = 4 + r.below(6);
        let at = r.below(len.div_ceil(2));
        let mut armed = None;
        let mut ops = vec![];
        for i in 0..len {
            let before = chain.head();
            let (fb, cb) = chain.with_store(|s| {
                (
                    s.manifest().unwrap().entries[0].first_block,
                    s.checkpoint(Stage::Senders),
                )
            });
            let op = gen_op(&mut r, before.0, fb);
            ops.push(op);
            if i == at {
                match arm.clone() {
                    Arm::Point(pt, probe, skip) => {
                        armed = (probe == Probe::Crash).then(|| (pt, visits(&dir, pt), skip));
                        dir.arm(pt, probe, skip);
                    }
                    Arm::Write(n, e, sticky) => dir.fail_write(n, e, sticky),
                    Arm::Sync(n, e) => dir.fail_sync(n, e),
                }
            }
            let res = run(p, &chain, op);
            let crashed = armed.is_some_and(|(pt, base, skip)| visits(&dir, pt) > base + skip);
            let what = format!("seed {seed} round {round} ops {ops:?} arm {arm:?}");
            if crashed || chain.with_store(|s| s.durability()) != Durability::Durable {
                assert!(res.is_err(), "{what}: a dead store reported success");
                let dead = take_any(chain.into_store());
                let pick = gen_pick(&mut r, dead.dir.pending());
                let what = format!("{what} {pick:?}");
                let (isc, img) = dead.image(pick);
                img.set_boot(&format!("boot-{round}x"));
                let next = img.clone();
                let (_, res) = restart(p, &isc, img);
                let (c, _) = res.unwrap_or_else(|e| panic!("{what}: restart refused: {e}"));
                assert_eq!(c.head(), dead.published, "{what}: head after restart");
                let lh = label_of(&p.t, c.head().1);
                let want = match op {
                    Op::Insert | Op::InsertCommit => Some(label(before.0 + 1)),
                    Op::SetHead(n) | Op::UnwindKeep(n) => (n < before.0).then(|| label(n)),
                    _ => None,
                };
                assert!(
                    c.head() == before || want.as_deref() == Some(lh.as_str()),
                    "{what}: head {lh} is neither side of the operation"
                );
                held(p, &c, &what);
                let ca = c.with_store(|s| s.checkpoint(Stage::Senders));
                assert!(ca <= cb.max(c.head().0), "{what}: checkpoint {ca} ahead");
                (chain, dir, crashes) = (c, next, crashes + 1);
                keep.push(isc);
                break;
            }
            if res.is_err() {
                dir.clear_faults(); // a refusal that left the store durable: the space is back
            }
        }
        dir.clear_faults();
        dir.arm("none", Probe::Io, 0); // an armed point that never fired must not fire later
    }
    reexecute(p, &chain, &format!("seed {seed} after {crashes} crashes"));
    crashes
}

#[test]
fn consecutive_crashes_on_one_datadir_restart_to_a_model_prefix() {
    let labels: Vec<String> = (1..=TOP).map(label).collect();
    let mut p = Parts::new(true, 0, &labels, BPF);
    p.retention = 4;
    let pts = points();
    let (n, first) = (env("XONE_P5_CHAINS", 150), env("XONE_P5_SEED", 1));
    let crashes: usize = (first..first + n).map(|s| crash_chain(&p, &pts, s)).sum();
    println!("P5: {n} chains, {crashes} crashes");
    assert!(crashes >= n as usize, "too few crashes fired: {crashes}");
}

/// Seeds 44 and 175 of the chain property. Seed 44 prunes a frozen chunk, backfills it as a
/// fresh v1 chunk and crashes at the next freeze; the stale `frozen_xseg` row made the restart read a
/// v2 file that was not there ("no header for canonical block #3").
#[test]
fn pinned_seeds_44_and_175_of_the_crash_chain_restart_to_a_model_prefix() {
    let labels: Vec<String> = (1..=TOP).map(label).collect();
    let mut p = Parts::new(true, 0, &labels, BPF);
    p.retention = 4;
    let pts = points();
    assert!(crash_chain(&p, &pts, 44) >= 1, "seed 44 no longer crashes");
    crash_chain(&p, &pts, 175);
}
