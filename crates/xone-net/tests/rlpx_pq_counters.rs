#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! PQ operations counters behind the `rlpx-pq` feature: `xone_p2p_rlpx_handshakes_total`
//! (`pq`, `legacy`, `failed`), `xone_p2p_rlpx_refusals_total` (`pq_required`, `hello`) and the
//! peers-by-transport gauge. One test in its own binary: the counters and `--rlpx.pq` are
//! process-wide, so no other handshake may run at the same time.
#![cfg(feature = "rlpx-pq")]

use std::time::Duration;

use alloy_primitives::B256;
use futures::SinkExt;
use reth_ecies::stream::ECIESStream as Reth;
use secp256k1::SecretKey;
use tokio::io::duplex;
use tokio::time::timeout;
use xone_net::ecies_pq::kem::{counters as c, Mode, PqOpts};
use xone_net::ecies_pq::stream::ECIESStream as Ours;
use xone_net::eth::{codes, Status62};
use xone_net::peers::{Config, Event, Peers};
use xone_net::rlpx::{encode_frame, peer_id, set_pq_mode, Cap, Conn, LocalHello, PqMode, PING};

const NET: u64 = 5551;

fn key(n: u8) -> SecretKey {
    SecretKey::from_secret_bytes([n; 32]).unwrap()
}

fn opts(mode: Mode) -> PqOpts {
    PqOpts::new(mode)
}

fn hello() -> LocalHello {
    LocalHello {
        name: "t".into(),
        caps: vec![Cap::eth(101)],
    }
}

/// `[pq, legacy, failed, pq_required, invalid_pq_extension, hello]`.
fn read() -> [u64; 6] {
    [
        c::pq(),
        c::legacy(),
        c::failed(),
        c::pq_required(),
        c::invalid_pq_extension(),
        c::hello(),
    ]
}

fn moved(before: [u64; 6]) -> [u64; 6] {
    let after = read();
    std::array::from_fn(|i| after[i] - before[i])
}

/// A fake peer dials the node with the process `--rlpx.pq` mode and finishes Status.
async fn join(node: &Peers, k: SecretKey) -> Conn<tokio::io::DuplexStream> {
    let (a, b) = duplex(64 * 1024);
    let fake = async {
        let mut conn = Conn::connect(b, k, node.id(), &hello()).await?;
        let st = Status62 {
            version: 101,
            network_id: NET,
            td: alloy_primitives::U256::from(5),
            head: B256::repeat_byte(0x42),
            genesis: B256::repeat_byte(0x42),
        };
        conn.send(codes::STATUS, &alloy_rlp::encode(st)).await?;
        let (code, _) = conn.recv().await?;
        assert_eq!(code, codes::STATUS);
        Ok::<_, xone_net::NetError>(conn)
    };
    let (r, f) = tokio::join!(node.attach(a, None), fake);
    assert_eq!(r.unwrap(), peer_id(&k));
    f.unwrap()
}

async fn until_disconnected(rx: &mut tokio::sync::mpsc::Receiver<Event>) {
    loop {
        let ev = timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("event timed out")
            .expect("event channel closed");
        if matches!(ev, Event::Disconnected { .. }) {
            return;
        }
    }
}

#[tokio::test]
async fn each_handshake_event_moves_only_its_own_counter() {
    let h = hello();

    // v5 to v5 through Conn: two pq handshakes (one per side), nothing failed
    let b0 = read();
    let (a, b) = duplex(1 << 16);
    let (x, y) = tokio::join!(
        Conn::connect_pq(a, key(1), peer_id(&key(2)), &h, opts(Mode::On)),
        Conn::accept_pq(b, key(2), &h, opts(Mode::On)),
    );
    assert!(x.unwrap().pq && y.unwrap().pq);
    assert_eq!(moved(b0), [2, 0, 0, 0, 0, 0], "v5 session");

    // a strict responder refuses a v4 dialer (unmodified reth-ecies, not counted) once
    let b0 = read();
    let (a, b) = duplex(1 << 16);
    let (_x, y) = tokio::join!(
        Reth::connect(a, key(1), peer_id(&key(2))),
        Conn::accept_pq(b, key(2), &h, opts(Mode::Strict)),
    );
    assert!(y.is_err());
    assert_eq!(moved(b0), [0, 0, 1, 1, 0, 0], "strict responder");

    // a strict initiator refuses a v4 responder once
    let b0 = read();
    let (a, b) = duplex(1 << 16);
    let (x, _y) = tokio::join!(
        Conn::connect_pq(a, key(1), peer_id(&key(2)), &h, opts(Mode::Strict)),
        Reth::incoming(b, key(2)),
    );
    assert!(x.is_err());
    assert_eq!(moved(b0), [0, 0, 1, 1, 0, 0], "strict initiator");

    // the ECIES handshake completes (one pq per side) and the peer's first frame is not Hello
    let b0 = read();
    let (a, b) = duplex(1 << 16);
    let bad_peer = async {
        let mut s = Ours::connect(a, key(1), peer_id(&key(2)), opts(Mode::On))
            .await
            .unwrap();
        s.send(encode_frame(PING, &[0xc0], false).unwrap())
            .await
            .unwrap();
        s
    };
    let (_s, y) = tokio::join!(bad_peer, Conn::accept_pq(b, key(2), &h, opts(Mode::On)));
    assert!(y.is_err());
    assert_eq!(moved(b0), [2, 0, 0, 0, 0, 1], "hello failed");

    // a dropped handshake future (the caller's timeout) counts as failed
    let b0 = read();
    let (a, _b) = duplex(1 << 16);
    let stuck = Conn::accept_pq(a, key(2), &h, opts(Mode::On));
    assert!(timeout(Duration::from_millis(50), stuck).await.is_err());
    assert_eq!(moved(b0), [0, 0, 1, 0, 0, 0], "abandoned handshake");

    // xone_p2p_peers_by_transport: the gauge follows connect and disconnect
    let cfg = Config::new("xone-test", NET, B256::repeat_byte(0x42));
    let (node, mut rx) = Peers::new(cfg, key(1));
    assert_eq!(node.transport_counts(), (0, 0));
    set_pq_mode(PqMode::On);
    let fake = join(&node, key(7)).await;
    assert!(fake.pq);
    assert_eq!(node.transport_counts(), (1, 0), "a v5 peer is pq");
    drop(fake);
    until_disconnected(&mut rx).await;
    assert_eq!(node.transport_counts(), (0, 0), "it left");
    set_pq_mode(PqMode::Off);
    let fake = join(&node, key(8)).await;
    assert!(!fake.pq);
    assert_eq!(node.transport_counts(), (0, 1), "a v4 peer is legacy");
    drop(fake);
    until_disconnected(&mut rx).await;
    assert_eq!(node.transport_counts(), (0, 0));
}
