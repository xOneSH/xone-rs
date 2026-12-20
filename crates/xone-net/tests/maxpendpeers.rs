#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `--maxpendpeers`: the inbound handshake pool. With N slots, N stalled inbound handshakes
//! hold them and one more inbound connection is refused busy at once; a slot comes back when its
//! handshake fails or times out; an established peer holds none; our own dials have their own pool.
//!
//! Timing: no assertion depends on a short deadline being met. A stalled handshake runs under a
//! 60 s timeout it never reaches, and a busy refusal must come within 10 s, far below it.

use std::time::{Duration, Instant};

use alloy_primitives::{B256, U256};
use secp256k1::SecretKey;
use tokio::io::{duplex, AsyncReadExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use xone_net::eth::{codes, Status62};
use xone_net::peers::{Config, Peers, DIAL_HANDSHAKES, MAX_HANDSHAKES};
use xone_net::rlpx::{peer_id, Cap, Conn, DisconnectReason, LocalHello, PeerId};
use xone_net::NetError;

const NET: u64 = 5551;
/// A handshake timeout no test reaches.
const LONG: Duration = Duration::from_secs(60);
/// The bound for anything that should happen at once.
const SOON: Duration = Duration::from_secs(10);

fn genesis() -> B256 {
    B256::repeat_byte(0x42)
}

fn key(i: u8) -> SecretKey {
    SecretKey::from_secret_bytes([i; 32]).unwrap()
}

fn node(max_handshakes: usize, handshake_timeout: Duration) -> Peers {
    let mut c = Config::new("xone-test", NET, genesis());
    c.max_handshakes = max_handshakes;
    c.handshake_timeout = handshake_timeout;
    Peers::new(c, key(1)).0
}

fn busy(p: &Peers) -> u64 {
    p.meter()
        .handshakes
        .iter()
        .find(|h| h.0 == "busy")
        .unwrap()
        .1
}

/// Wait until `n` inbound handshakes hold a slot.
async fn pending(p: &Peers, n: usize) {
    let start = Instant::now();
    while p.pending_handshakes() != n {
        assert!(
            start.elapsed() < SOON,
            "{} inbound handshakes in progress, want {n}",
            p.pending_handshakes()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A TCP pair: our end (silent unless written) and the node's accepted end.
async fn tcp_pair(l: &TcpListener) -> (TcpStream, TcpStream) {
    let ours = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
    let (theirs, _) = l.accept().await.unwrap();
    (ours, theirs)
}

/// A fake peer that completes ECIES, Hello and Status with the node.
async fn fake_connect(
    io: DuplexStream,
    k: SecretKey,
    node: PeerId,
) -> Result<Conn<DuplexStream>, NetError> {
    let hello = LocalHello {
        name: "fake".into(),
        caps: vec![Cap::eth(101), Cap::eth(100)],
    };
    let mut conn = Conn::connect(io, k, node, &hello).await?;
    let status = alloy_rlp::encode(Status62 {
        version: u32::try_from(conn.eth_version).unwrap(),
        network_id: NET,
        td: U256::from(5),
        head: genesis(),
        genesis: genesis(),
    });
    conn.send(codes::STATUS, &status).await?;
    let (code, _) = conn.recv().await?;
    assert_eq!(code, codes::STATUS);
    Ok(conn)
}

#[tokio::test]
async fn n_plus_one_concurrent_inbound_handshakes_get_one_busy_refusal() {
    const N: usize = 3;
    let p = node(N, LONG);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut silent = Vec::new();
    let mut held = Vec::new();
    for _ in 0..N {
        let (ours, theirs) = tcp_pair(&l).await;
        silent.push(ours);
        let p = p.clone();
        held.push(tokio::spawn(async move { p.accept(theirs).await }));
    }
    pending(&p, N).await;
    assert_eq!(p.meter().pending_handshakes, 3);

    // the N+1th is refused without waiting for a handshake, and the remote sees the close
    let (mut ours, theirs) = tcp_pair(&l).await;
    let r = timeout(SOON, p.accept(theirs))
        .await
        .expect("a busy refusal must not wait for the handshake timeout");
    assert!(
        matches!(r, Err(NetError::Rejected(DisconnectReason::TooManyPeers))),
        "{r:?}"
    );
    let mut buf = [0u8; 1];
    let n = timeout(SOON, ours.read(&mut buf))
        .await
        .expect("the refused socket must be closed at once");
    assert!(matches!(n, Ok(0) | Err(_)), "{n:?}");
    assert_eq!(busy(&p), 1);
    assert_eq!(p.pending_handshakes(), N);

    // the stalled remotes hang up: every handshake fails and gives its slot back
    drop(silent);
    for h in held {
        let r = timeout(SOON, h)
            .await
            .expect("handshake not ended")
            .unwrap();
        assert!(
            !matches!(
                r,
                Err(NetError::Rejected(DisconnectReason::TooManyPeers)) | Ok(_)
            ),
            "{r:?}"
        );
    }
    pending(&p, 0).await;

    // the pool is whole again: N new inbound handshakes start, none is busy
    let mut again = Vec::new();
    for _ in 0..N {
        let (ours, theirs) = tcp_pair(&l).await;
        let p = p.clone();
        again.push((ours, tokio::spawn(async move { p.accept(theirs).await })));
    }
    pending(&p, N).await;
    assert_eq!(busy(&p), 1);
    for (_, h) in &again {
        h.abort();
    }
}

#[tokio::test]
async fn a_timed_out_handshake_gives_its_slot_back() {
    let p = node(1, Duration::from_millis(200));
    let (a, _silent) = duplex(1024);
    let r = timeout(SOON, p.attach(a, None)).await.unwrap();
    assert!(matches!(r, Err(NetError::Timeout("handshake"))), "{r:?}");
    assert_eq!(p.pending_handshakes(), 0);
    // the one slot is free: the next inbound handshake runs (and times out) instead of busy
    let (b, _silent) = duplex(1024);
    let r = timeout(SOON, p.attach(b, None)).await.unwrap();
    assert!(matches!(r, Err(NetError::Timeout("handshake"))), "{r:?}");
    assert_eq!(busy(&p), 0);
}

#[tokio::test]
async fn established_peers_hold_no_handshake_slot() {
    let p = node(1, LONG);
    let mut open = Vec::new();
    for i in 2..6 {
        let (a, b) = duplex(64 * 1024);
        let (r, f) = tokio::join!(p.attach(a, None), fake_connect(b, key(i), p.id()));
        open.push(f.unwrap());
        assert_eq!(r.unwrap(), peer_id(&key(i)));
        assert_eq!(p.pending_handshakes(), 0);
    }
    assert_eq!(p.snapshot().len(), 4);
    assert_eq!(busy(&p), 0);
}

#[tokio::test]
async fn a_full_inbound_pool_leaves_the_dial_pool_whole() {
    let p = node(1, Duration::from_millis(500));
    let (a, _silent) = duplex(1024);
    let held = {
        let p = p.clone();
        tokio::spawn(async move { p.attach(a, None).await })
    };
    pending(&p, 1).await;
    // two dials at once, more than the inbound pool: both run their handshake
    let (d1, _s1) = duplex(1024);
    let (d2, _s2) = duplex(1024);
    let (r1, r2) = tokio::join!(
        p.attach(d1, Some(peer_id(&key(2)))),
        p.attach(d2, Some(peer_id(&key(3))))
    );
    for r in [r1, r2] {
        assert!(matches!(r, Err(NetError::Timeout("handshake"))), "{r:?}");
    }
    assert_eq!(busy(&p), 0);
    assert!(held.await.unwrap().is_err());
}

#[test]
fn zero_is_the_default_and_the_gauge_shows_the_pool() {
    assert_eq!((MAX_HANDSHAKES, DIAL_HANDSHAKES), (64, 64));
    for (set, want) in [(0, 64), (1, 1), (128, 128)] {
        let m = node(set, LONG).meter();
        assert_eq!((m.max_handshakes, m.pending_handshakes), (want, 0), "{set}");
    }
}
