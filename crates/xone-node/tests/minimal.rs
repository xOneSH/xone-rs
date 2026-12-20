#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Minimal mode on the committed Apothem vectors, blocks 0..=1800 (V1: the
//! V2 window vectors need the 294 MB pivot state, which is not in the tree). A full node makes the
//! snapshot at block 100 and the state of block 100 is imported into an empty datadir. That node
//! then follows 101..=1800 from a fake peer only (the net and chain services, no other source): the
//! V1 epoch checkpoints 900 and 1800, and the reward of 1,800 (it reads 1,799 blocks of bodies, which
//! the snapshot carries). A second minimal node prunes below the derived floor as it follows, and is
//! restarted.

mod common;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use alloy_primitives::{B256, U256};
use common::{parts, scratch, vectors};
use tokio::runtime::Runtime;
use xone_chainspec::Network;
use xone_net::{
    eth::{Block as WireBlock, BlockBody, GetHeaders, Message, Origin},
    peers::{Config as PeersConfig, Event, Peers},
};
use xone_node::{
    datadir,
    services::{
        self,
        core::{now, Core},
        store::{load_ckpt, save_ckpt},
    },
    snapshot::{export_datadir, import_datadir, verify_snapshot},
    Config,
};
use xone_state::trie::flat_root;
use xone_sync::bootstrap::{Class, Missing};

const AT: u64 = 100;
const DAY: u64 = 86_400;
const STAMP: &str = "xone/v0.0.0-test/linux-x86_64/rustc1";

fn serve(
    rt: &Runtime,
    blocks: Arc<Vec<WireBlock>>,
    peers: Peers,
    mut rx: tokio::sync::mpsc::Receiver<Event>,
) {
    rt.spawn(async move {
        while let Some(ev) = rx.recv().await {
            let Event::Message { peer, msg, .. } = ev else {
                continue;
            };
            let reply = match msg {
                Message::GetBlockHeaders {
                    id,
                    query:
                        GetHeaders {
                            origin,
                            amount,
                            skip,
                            reverse,
                        },
                } => {
                    let mut at = match origin {
                        Origin::Number(n) => Some(n),
                        Origin::Hash(h) => blocks
                            .iter()
                            .position(|b| b.header.hash() == h)
                            .map(|i| i as u64),
                    };
                    let mut headers = vec![];
                    while let Some(n) = at.filter(|_| (headers.len() as u64) < amount) {
                        let Some(b) = blocks.get(n as usize) else {
                            break;
                        };
                        headers.push(b.header.clone());
                        let step = skip + 1;
                        at = if reverse {
                            n.checked_sub(step)
                        } else {
                            Some(n + step)
                        };
                    }
                    Message::BlockHeaders { id, headers }
                }
                Message::GetBlockBodies { id, hashes } => Message::BlockBodies {
                    id,
                    bodies: hashes
                        .iter()
                        .filter_map(|h| blocks.iter().find(|b| b.header.hash() == *h))
                        .map(|b| BlockBody {
                            transactions: b.transactions.clone(),
                            uncles: b.uncles.clone(),
                            withdrawals: b.withdrawals.clone(),
                        })
                        .collect(),
                },
                _ => continue,
            };
            let _ = peers.send(&peer, reply);
        }
    });
}

/// A full node of the first 120 blocks, its snapshot at block 100, and the pins file.
fn snapshot(
    blocks: &[WireBlock],
    tag: &str,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let full = scratch(&format!("{tag}-full"));
    let core = Core::open(spec.clone(), &genesis, &full.join("xone"), 100).unwrap();
    for b in &blocks[1..=120] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    drop(core);
    let out = full.join("snapshot.xsnap");
    let t = Instant::now();
    let d = export_datadir(&spec, &genesis, &full, &out, Some(AT), now(), DAY).unwrap();
    println!(
        "export: block {} {} accounts {} slots {} codes {} headers {} bodies, {} bytes, {:.2}s",
        d.at,
        d.accounts,
        d.slots,
        d.codes,
        d.headers,
        d.bodies,
        d.bytes,
        t.elapsed().as_secs_f64()
    );
    let pins = full.join("pins.txt");
    std::fs::write(
        &pins,
        format!(
            "# the checkpoint\n{AT} {}\n",
            blocks[AT as usize].header.hash()
        ),
    )
    .unwrap();
    (full, out, pins)
}

fn import(blocks: &[WireBlock], tag: &str) -> std::path::PathBuf {
    let (_full, out, pins) = snapshot(blocks, tag);
    let min = scratch(&format!("{tag}-min"));
    let t = Instant::now();
    let done = import_datadir(
        &Network::Apothem.spec(),
        &min,
        &out,
        Some(&pins),
        now(),
        7 * DAY,
        None,
    )
    .unwrap();
    println!(
        "import: {} accounts {} slots {} chunks, {:.2}s",
        done.stats.accounts,
        done.stats.slots,
        done.stats.chunks,
        t.elapsed().as_secs_f64()
    );
    assert_eq!(
        done.anchor.state_root,
        blocks[AT as usize].header.state_root
    );
    let _ = std::fs::remove_dir_all(&_full);
    min
}

#[test]
#[ignore = "follows 1,700 blocks through the services: ~3 min release, >10 min debug; run with --ignored"]
fn a_minimal_node_follows_two_checkpoints_and_a_reward_from_a_fake_peer_only() {
    let blocks = Arc::new(vectors(1800));
    let min = import(&blocks, "peer");

    // refused: a minimal node needs --minimal, and a full node never starts as one
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    assert!(Core::open(spec.clone(), &genesis, &min.join("xone"), 0).is_err());
    let empty = scratch("peer-empty");
    assert!(Core::open_with(spec, &genesis, &empty.join("xone"), 0, true, false).is_err());

    let mut cfg = Config::default();
    cfg.set("apothem", "true").unwrap();
    cfg.set("minimal", "true").unwrap();
    cfg.datadir = min.clone();
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    cfg.ipc.disabled = true;
    let (marker, net, genesis) = datadir::prepare_chain(&cfg).unwrap();
    let mut built = services::build(&cfg, &marker, net, &genesis, STAMP).unwrap();
    assert_eq!(built.core.head(), (AT, blocks[AT as usize].header.hash()));
    built.node.start().unwrap();

    let rt = Runtime::new().unwrap();
    let mut pc = PeersConfig::new("fake", 51, built.core.genesis);
    pc.head = blocks[1800].header.hash();
    pc.td = U256::from(10_000_000u64);
    let (fake, rx) = Peers::new(
        pc,
        secp256k1::SecretKey::from_secret_bytes([7u8; 32]).unwrap(),
    );
    serve(&rt, blocks.clone(), fake.clone(), rx);
    let (a, b) = tokio::io::duplex(1 << 20);
    let (ours, our_id) = (built.net.peers.clone(), built.net.id);
    let (r1, r2) =
        rt.block_on(async { tokio::join!(ours.attach(a, None), fake.attach(b, Some(our_id))) });
    r1.unwrap();
    r2.unwrap();

    let t = Instant::now();
    while built.core.head().0 < 1800 {
        assert!(
            t.elapsed() < Duration::from_secs(600),
            "head {:?}",
            built.core.head()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    println!(
        "followed 101..=1800 from the fake peer in {:.1}s",
        t.elapsed().as_secs_f64()
    );
    assert_eq!(built.core.head(), (1800, blocks[1800].header.hash()));
    let state = built
        .core
        .chain
        .with_store(|s| flat_root(s.head_flat().unwrap()));
    assert_eq!(state, blocks[1800].header.state_root);
    built.node.stop().unwrap();
    let _ = std::fs::remove_dir_all(&min);
}

/// an anchored datadir whose install carried the pivot's total difficulty (what
/// `--syncmode snap` derives from the source's Status) reports the td of a full node at the same
/// head, before and after a restart. The Status td is `hist.td` (`services::build`, `chain.rs`).
#[test]
fn an_anchored_node_with_the_pivot_td_reports_the_td_of_a_full_node() {
    let blocks = vectors(120);
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let full = scratch("td-full");
    let core = Core::open(spec.clone(), &genesis, &full.join("xone"), 100).unwrap();
    for b in &blocks[1..=102] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    let want = core.hist.read().td;
    drop(core);
    let _ = std::fs::remove_dir_all(&full);
    let at_pivot = want - blocks[101].header.difficulty - blocks[102].header.difficulty;

    let min = import(&blocks, "td");
    let dir = min.join("xone");
    // a snapshot file carries no td; the snap install writes the pivot's into this checkpoint
    let mut ck = load_ckpt(&dir, AT, |_| true).unwrap();
    assert_eq!((ck.number, ck.td), (AT, U256::ZERO));
    ck.td = at_pivot;
    save_ckpt(&dir, &ck).unwrap();
    let core = Core::open_with(spec.clone(), &genesis, &dir, 100, true, false).unwrap();
    assert_eq!(core.hist.read().td, at_pivot);
    for b in &blocks[101..=102] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    assert_eq!(core.head(), (102, blocks[102].header.hash()));
    assert_eq!(core.hist.read().td, want);
    drop(core);
    let core = Core::open_with(spec, &genesis, &dir, 100, true, false).unwrap();
    assert_eq!(core.head().0, 102);
    assert_eq!(core.hist.read().td, want);
    let _ = std::fs::remove_dir_all(&min);
}

/// the refusal names the block the datadir was installed at, not the head, and keeps it
/// while the head moves and across a restart.
#[test]
fn the_refusal_pivot_is_the_anchor_and_does_not_move_with_the_head() {
    let blocks = vectors(120);
    let min = import(&blocks, "pivot");
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let dir = min.join("xone");
    let core = Core::open_with(spec.clone(), &genesis, &dir, 100, true, false).unwrap();
    assert_eq!(core.held().unwrap().pivot, AT);
    for b in &blocks[101..=102] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    assert_eq!(core.head().0, 102);
    assert_eq!(core.held().unwrap().pivot, AT);
    drop(core);
    let core = Core::open_with(spec, &genesis, &dir, 100, true, false).unwrap();
    assert_eq!(core.held().unwrap().pivot, AT);
    let _ = std::fs::remove_dir_all(&min);
}

#[test]
fn a_minimal_node_prunes_to_its_floor_restarts_and_answers_for_the_rest_with_the_typed_error() {
    let blocks = vectors(1800);
    let min = import(&blocks, "prune");
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let dir = min.join("xone");
    let mut core = Core::open_with(spec.clone(), &genesis, &dir, 100, true, false).unwrap();
    core.prune_slack = 0;
    let held0 = core.held().unwrap();
    assert_eq!((held0.headers_from, held0.records_from), (0, 0));
    for b in &blocks[101..=1800] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    assert_eq!(core.head(), (1800, blocks[1800].header.hash()));
    // the floor of head 1800 is 1 for headers and 2 for bodies and receipts (windows 1,800 and 1,799),
    // and 1 for all of them with what a snap client pivoting 128 blocks lower reads
    let held = core.held().unwrap();
    assert_eq!((held.headers_from, held.records_from), (1, 1));
    assert!(held.is_within(Class::Header, 1).is_ok());
    assert_eq!(
        held.is_within(Class::Header, 0),
        Err(Missing::UnsupportedHistory {
            class: Class::Header,
            block: 0,
            floor: 1,
            pivot: AT
        })
    );
    assert!(matches!(
        held.is_within(Class::Body, 0),
        Err(Missing::UnsupportedHistory {
            class: Class::Body,
            ..
        })
    ));
    {
        let h = core.hist.read();
        assert_eq!(h.base, 1);
        assert!(h.at(0).is_none() && h.at(1).is_some());
        assert!(h.at(1).unwrap().body.transactions.is_empty());
    }
    let want = (1800, blocks[1800].header.hash());
    // the import writes its checkpoints in the background; the close waits for the last one
    drop(core);
    // only the newest state checkpoint is kept
    let ckpts: Vec<_> = std::fs::read_dir(dir.join("state"))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(ckpts.len(), 1, "{ckpts:?}");

    // restart: the files are the pruned generation, the checkpoint is block 1800
    let core = Core::open_with(spec, &genesis, &dir, 100, true, false).unwrap();
    assert_eq!(core.head(), want);
    assert_eq!(core.held().unwrap(), held);
    let root: B256 = core.chain.with_store(|s| flat_root(s.head_flat().unwrap()));
    assert_eq!(root, blocks[1800].header.state_root);
    let _ = std::fs::remove_dir_all(&min);
}

/// `verify_snapshot` runs the import checks and installs nothing: it accepts the exported
/// file with its pins, refuses a wrong pin and a damaged file, and leaves no staging file and no
/// datadir behind.
#[test]
fn verify_only_checks_a_snapshot_and_installs_nothing() {
    let blocks = vectors(120);
    let (full, out, pins) = snapshot(&blocks, "verify");
    let spec = Network::Apothem.spec();
    let stage = scratch("verify-stage");
    let left = || std::fs::read_dir(&stage).unwrap().count();

    let d = verify_snapshot(&spec, &out, &pins, &stage, now(), 7 * DAY).unwrap();
    assert_eq!(d.anchor.number, AT);
    assert_eq!(d.anchor.state_root, blocks[AT as usize].header.state_root);
    assert!(d.stats.accounts > 0 && d.stats.chunks > 1);
    assert_eq!(left(), 0, "the staging file is removed");

    // a pin of another hash at the checkpoint is refused
    let bad = full.join("bad-pins.txt");
    std::fs::write(&bad, format!("{AT} {}\n", B256::repeat_byte(7))).unwrap();
    assert!(verify_snapshot(&spec, &out, &bad, &stage, now(), 7 * DAY).is_err());
    assert_eq!(left(), 0);

    // a flipped byte in the middle of the file is refused
    let mut raw = std::fs::read(&out).unwrap();
    let mid = raw.len() / 2;
    raw[mid] ^= 0xff;
    let torn = full.join("torn.xsnap");
    std::fs::write(&torn, raw).unwrap();
    assert!(verify_snapshot(&spec, &torn, &pins, &stage, now(), 7 * DAY).is_err());
    assert_eq!(left(), 0);
    let _ = std::fs::remove_dir_all(&full);
}

/// with a staging directory the buffer of checked chunks is there, not in the datadir; a cut
/// file leaves it in the staging directory for the next run, and a complete run removes it.
#[test]
fn import_staging_sits_in_the_given_directory_and_resumes_from_it() {
    let blocks = vectors(120);
    let (full, out, pins) = snapshot(&blocks, "staging");
    let spec = Network::Apothem.spec();
    let stage = scratch("staging-dir");
    let dd = scratch("staging-dd");
    let parts = |d: &std::path::Path| {
        std::fs::read_dir(d)
            .map(|r| {
                r.flatten()
                    .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
                    .count()
            })
            .unwrap_or(0)
    };
    // a cut file: refused, the checked chunks stay in the staging directory only
    let raw = std::fs::read(&out).unwrap();
    let cut = full.join("cut.xsnap");
    std::fs::write(&cut, &raw[..raw.len() * 3 / 4]).unwrap();
    assert!(import_datadir(&spec, &dd, &cut, Some(&pins), now(), 7 * DAY, Some(&stage)).is_err());
    assert_eq!(parts(&stage), 1);
    assert_eq!(parts(&dd.join("xone")), 0);
    // the whole file with the same staging directory resumes and installs; the buffer is removed
    let done = import_datadir(&spec, &dd, &out, Some(&pins), now(), 7 * DAY, Some(&stage)).unwrap();
    assert!(done.stats.resumed_from.is_some());
    assert_eq!(
        done.anchor.state_root,
        blocks[AT as usize].header.state_root
    );
    assert_eq!(parts(&stage), 0);
    let _ = std::fs::remove_dir_all(&full);
}

/// every committed block has its exact total difficulty, by number and hash, through a
/// restart; an anchored datadir knows it from the pivot when the install carried it, and an
/// anchored one without (a snapshot file) answers unknown, never a value counted from its start.
#[test]
fn total_difficulty_is_indexed_per_block_and_never_invented() {
    let blocks = vectors(120);
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let full = scratch("td-index");
    let core = Core::open(spec.clone(), &genesis, &full.join("xone"), 100).unwrap();
    for b in &blocks[1..=102] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    let mut want = genesis.difficulty;
    let mut tds = vec![want];
    for b in &blocks[1..=102] {
        want += b.header.difficulty;
        tds.push(want);
    }
    for n in [0u64, 1, 50, 101, 102] {
        let h = core.hist.read().header_at(n).unwrap().hash();
        assert_eq!(core.td(n, h), Some(tds[n as usize]), "block {n}");
        assert_eq!(core.td(n, B256::repeat_byte(1)), None);
    }
    assert_eq!(core.hist.read().td, want);
    drop(core);
    let core = Core::open(spec.clone(), &genesis, &full.join("xone"), 100).unwrap();
    assert_eq!(core.td(102, blocks[102].header.hash()), Some(want));
    assert_eq!(core.td(7, blocks[7].header.hash()), Some(tds[7]));
    drop(core);
    let _ = std::fs::remove_dir_all(&full);

    // anchored, the snapshot file carries no td: unknown, also for the blocks imported after it
    let min = import(&blocks, "td-index-anchored");
    let dir = min.join("xone");
    let core = Core::open_with(spec.clone(), &genesis, &dir, 100, true, false).unwrap();
    for b in &blocks[101..=102] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    assert_eq!(core.td(102, blocks[102].header.hash()), None);
    drop(core);
    // the pivot's td known (a snap install): the index starts there and continues
    let mut ck = load_ckpt(&dir, AT, |_| true).unwrap();
    ck.td = tds[AT as usize];
    save_ckpt(&dir, &ck).unwrap();
    let core = Core::open_with(spec, &genesis, &dir, 100, true, false).unwrap();
    assert_eq!(
        core.td(AT, blocks[AT as usize].header.hash()),
        Some(tds[AT as usize])
    );
    let _ = std::fs::remove_dir_all(&min);
}
