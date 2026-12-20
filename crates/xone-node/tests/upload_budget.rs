#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `--p2p.maxupload` on the serving path: a full Apothem node (blocks 0..=40, built through
//! `services::build` with a 64 KiB budget) and a fake peer on an in-memory link. Block bodies and a
//! snap request are answered while budget is left. Once it is spent, bodies, receipts and snap
//! requests get the protocol's empty answer, but headers are still served, a new block from the peer
//! is still imported, and `xone_p2p_upload_budget_remaining_bytes` is 0.

mod common;

use std::time::{Duration, Instant};

use alloy_primitives::{B256, U256};
use common::{parts, scratch, vectors};
use tokio::{runtime::Runtime, sync::mpsc::Receiver};
use xone_chainspec::Network;
use xone_net::{
    eth::{GetHeaders, Message, NewBlock, Origin},
    peers::{Config as PeersConfig, Event, Peers},
    rlpx::Sub,
};
use xone_node::{
    datadir,
    services::{
        self,
        core::{now, Core},
        upload_budget,
    },
    Config,
};
use xone_snap::codec::{GetAccountRange, Message as Snap};

const STAMP: &str = "xone/v0.0.0-test/linux-x86_64/rustc1";
const HEAD: usize = 40;
const HEAD_N: u64 = 40;
/// `--p2p.maxupload 64K`.
const BUDGET: u64 = 64 << 10;

/// The next message from `rx` that `pick` accepts, within 20 s.
fn reply<T>(rt: &Runtime, rx: &mut Receiver<Event>, pick: impl Fn(Message) -> Option<T>) -> T {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let left = end.saturating_duration_since(Instant::now());
        let ev = rt
            .block_on(async { tokio::time::timeout(left, rx.recv()).await })
            .expect("no answer in 20 s")
            .expect("peer events ended");
        if let Event::Message { msg, .. } = ev {
            if let Some(t) = pick(msg) {
                return t;
            }
        }
    }
}

#[test]
fn bulk_answers_are_empty_after_the_budget_and_headers_and_blocks_still_flow() {
    let blocks = vectors(HEAD + 1);
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let dir = scratch("upload-budget");
    {
        let core = Core::open(spec, &genesis, &dir.join("xone"), 0).unwrap();
        for b in &blocks[1..=HEAD] {
            let (h, body) = parts(b);
            core.import(h, body, now()).unwrap();
        }
    }
    let mut cfg = Config::default();
    cfg.set("apothem", "true").unwrap();
    cfg.set("p2p.maxupload", "64K").unwrap();
    cfg.datadir = dir.clone();
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    cfg.ipc.disabled = true;
    let (marker, spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    let mut built = services::build(&cfg, &marker, spec, &genesis, STAMP).unwrap();
    assert_eq!(built.core.head().0, HEAD_N);
    built.node.start().unwrap();
    assert_eq!(upload_budget::remaining(), Some(BUDGET));

    let rt = Runtime::new().unwrap();
    let pc = PeersConfig::new("fake", 51, built.core.genesis);
    let (fake, mut rx) = Peers::new(
        pc,
        secp256k1::SecretKey::from_secret_bytes([9u8; 32]).unwrap(),
    );
    let (a, b) = tokio::io::duplex(1 << 20);
    let (ours, our_id) = (built.net.peers.clone(), built.net.id);
    let (r1, r2) =
        rt.block_on(async { tokio::join!(ours.attach(a, None), fake.attach(b, Some(our_id))) });
    r1.unwrap();
    r2.unwrap();

    let hashes: Vec<B256> = blocks[1..=HEAD].iter().map(|b| b.header.hash()).collect();
    let root = blocks[HEAD].header.state_root;
    let snap = |id: u64| Message::Sub {
        sub: Sub::Snap,
        code: xone_snap::codec::GET_ACCOUNT_RANGE,
        body: Snap::GetAccountRange(GetAccountRange {
            id,
            root,
            origin: B256::ZERO,
            limit: B256::repeat_byte(0xff),
            bytes: 512 * 1024,
        })
        .encode()
        .into(),
    };
    let accounts = |rt: &Runtime, rx: &mut Receiver<Event>| {
        reply(rt, rx, |m| match m {
            Message::Sub {
                sub: Sub::Snap,
                code,
                body,
            } => match Snap::decode(code, &body) {
                Ok(Snap::AccountRange(r)) => Some(r.accounts.len()),
                _ => None,
            },
            _ => None,
        })
    };
    let bodies = |rt: &Runtime, rx: &mut Receiver<Event>, id: u64| {
        fake.send(
            &our_id,
            Message::GetBlockBodies {
                id: Some(id),
                hashes: hashes.clone(),
            },
        )
        .unwrap();
        reply(rt, rx, |m| match m {
            Message::BlockBodies { bodies, .. } => Some(bodies.len()),
            _ => None,
        })
    };

    // budget left: every body, then a snap answer with accounts (it spends the rest)
    let first = bodies(&rt, &mut rx, 1);
    assert_eq!(first, HEAD, "bodies before the budget is spent");
    let left = upload_budget::remaining().unwrap();
    assert!(left > 0 && left < BUDGET, "left {left}");
    fake.send(&our_id, snap(2)).unwrap();
    let before = accounts(&rt, &mut rx);
    assert!(before > 0, "snap answer before the budget is spent");
    let mut id = 3;
    while bodies(&rt, &mut rx, id) > 0 {
        id += 1;
        assert!(id < 200, "the budget never ran out");
    }
    assert_eq!(upload_budget::remaining(), Some(0), "the gauge reaches 0");

    // spent: bodies, receipts and snap get the empty answer
    assert_eq!(bodies(&rt, &mut rx, 1000), 0);
    fake.send(
        &our_id,
        Message::GetReceipts {
            id: Some(1001),
            first_index: 0,
            hashes: hashes.clone(),
        },
    )
    .unwrap();
    let receipts = reply(&rt, &mut rx, |m| match m {
        Message::Receipts { per_block, .. } => Some(per_block.len()),
        _ => None,
    });
    assert_eq!(receipts, 0);
    fake.send(&our_id, snap(1002)).unwrap();
    assert_eq!(
        accounts(&rt, &mut rx),
        0,
        "snap answer after the budget is spent"
    );

    // headers are never limited
    fake.send(
        &our_id,
        Message::GetBlockHeaders {
            id: Some(1003),
            query: GetHeaders {
                origin: Origin::Number(1),
                amount: 10,
                skip: 0,
                reverse: false,
            },
        },
    )
    .unwrap();
    let headers = reply(&rt, &mut rx, |m| match m {
        Message::BlockHeaders { headers, .. } => Some(headers.len()),
        _ => None,
    });
    assert_eq!(headers, 10);

    // a new block from the peer still reaches the chain
    let next = blocks[HEAD + 1].clone();
    fake.send(
        &our_id,
        Message::NewBlock(Box::new(NewBlock {
            block: next.clone(),
            td: U256::from(HEAD_N + 1) * U256::from(2u8),
        })),
    )
    .unwrap();
    let t = Instant::now();
    while built.core.head().0 < HEAD_N + 1 {
        assert!(
            t.elapsed() < Duration::from_secs(30),
            "the new block was not imported"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(built.core.head().1, next.header.hash());
    assert_eq!(upload_budget::remaining(), Some(0));
    built.node.stop().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
