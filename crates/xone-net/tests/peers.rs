#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Sessions over in-memory pipes: real ECIES, Hello and Status on both sides, fake peers that
//! can send any frame. Deterministic keys; no sockets.

use std::time::{Duration, Instant};

use alloy_primitives::{B256, U256};
use secp256k1::SecretKey;
use tokio::io::{duplex, DuplexStream};
use tokio::sync::mpsc::Receiver;
use tokio::time::timeout;
use xone_net::eth::{self, codes, BftMessage, Framing, GetHeaders, Message, Origin, Status62};
use xone_net::peers::{Config, Event, Peers};
use xone_net::rlpx::{peer_id, Cap, Conn, DisconnectReason, LocalHello, PeerId};
use xone_net::NetError;
use xone_primitives::{BlockInfo, Vote};

const NET: u64 = 5551;
const T: Duration = Duration::from_secs(10);

fn genesis() -> B256 {
    B256::repeat_byte(0x42)
}

fn key(i: u8) -> SecretKey {
    SecretKey::from_secret_bytes([i; 32]).unwrap()
}

fn cfg() -> Config {
    Config::new("xone-test", NET, genesis())
}

fn status(version: u64, network_id: u64) -> Vec<u8> {
    alloy_rlp::encode(Status62 {
        version: u32::try_from(version).unwrap(),
        network_id,
        td: U256::from(5),
        head: genesis(),
        genesis: genesis(),
    })
}

fn both() -> Vec<Cap> {
    vec![Cap::eth(101), Cap::eth(100)]
}

fn vote(round: u64) -> BftMessage {
    BftMessage::Vote(Vote {
        proposed_block_info: BlockInfo {
            hash: B256::repeat_byte(9),
            round,
            number: 10,
        },
        signature: vec![1; 65].into(),
        gap_number: 450,
    })
}

struct Fake {
    conn: Conn<DuplexStream>,
}

impl Fake {
    /// Next eth message of the node as `(code, body)`.
    async fn recv(&mut self) -> Result<(u64, Vec<u8>), NetError> {
        timeout(T, self.conn.recv())
            .await
            .expect("fake recv timed out")
    }

    /// Read until the node disconnects; the reason it gave.
    async fn until_disconnect(&mut self) -> DisconnectReason {
        loop {
            match self.recv().await {
                Err(NetError::Disconnect(r)) => return r,
                Err(e) => panic!("expected a Disconnect, got {e}"),
                Ok(_) => {}
            }
        }
    }

    async fn send(&mut self, code: u64, body: &[u8]) {
        self.conn.send(code, body).await.unwrap();
    }
}

async fn fake_connect(
    io: DuplexStream,
    k: SecretKey,
    node: PeerId,
    caps: Vec<Cap>,
    status: impl FnOnce(u64) -> Vec<u8>,
) -> Result<Fake, NetError> {
    let mut conn = Conn::connect(
        io,
        k,
        node,
        &LocalHello {
            name: "fake".into(),
            caps,
        },
    )
    .await?;
    let v = conn.eth_version;
    conn.send(codes::STATUS, &status(v)).await?;
    let (code, _) = conn.recv().await?;
    assert_eq!(code, codes::STATUS);
    Ok(Fake { conn })
}

/// The node accepts an inbound connection from a fake with key `k`.
async fn join_with(
    node: &Peers,
    k: SecretKey,
    caps: Vec<Cap>,
    buf: usize,
    st: impl FnOnce(u64) -> Vec<u8>,
) -> (Result<PeerId, NetError>, Result<Fake, NetError>) {
    let (a, b) = duplex(buf);
    tokio::join!(
        node.attach(a, None),
        fake_connect(b, k, node.id(), caps, st)
    )
}

async fn join(node: &Peers, k: SecretKey) -> Fake {
    let (r, f) = join_with(node, k, both(), 64 * 1024, |v| status(v, NET)).await;
    assert_eq!(r.unwrap(), peer_id(&k));
    f.unwrap()
}

async fn next_event(rx: &mut Receiver<Event>) -> Event {
    timeout(T, rx.recv())
        .await
        .expect("event timed out")
        .expect("event channel closed")
}

/// The next `Message` event, skipping Connected.
async fn next_msg(rx: &mut Receiver<Event>) -> (PeerId, Message) {
    loop {
        if let Event::Message { peer, msg, .. } = next_event(rx).await {
            return (peer, msg);
        }
    }
}

async fn expect_disconnected(rx: &mut Receiver<Event>, who: PeerId) {
    loop {
        if matches!(next_event(rx).await, Event::Disconnected { peer } if peer == who) {
            return;
        }
    }
}

fn headers_request(f: Framing, id: u64) -> Vec<u8> {
    let msg = Message::GetBlockHeaders {
        id: (f == Framing::RequestId).then_some(id),
        query: GetHeaders {
            origin: Origin::Number(0),
            amount: 1,
            skip: 0,
            reverse: false,
        },
    };
    eth::encode(f, &msg).unwrap().1
}

/// `n` peers connected, `stalled` of them never read again. Returns how long `shutdown` took and
/// its report, after checking every healthy peer got a Quitting disconnect.
async fn shutdown_trial(
    n: u8,
    stalled: u8,
    mut c: Config,
) -> (Duration, xone_net::peers::ShutdownReport) {
    c.max_peers = usize::from(n);
    // every peer here dials in: no slots are kept for outbound peers
    c.dial_ratio = 0;
    let (node, _events) = Peers::new(c, key(1));
    let mut healthy = Vec::new();
    for i in 0..n {
        let k = key(2 + i);
        if i < stalled {
            // a small pipe that nobody reads: after a few messages a write to this peer blocks
            let (r, f) = join_with(&node, k, both(), 1024, |v| status(v, NET)).await;
            r.unwrap();
            let f = f.unwrap();
            let id = peer_id(&k);
            for r in 0..40 {
                node.send(
                    &id,
                    Message::BlockHeaders {
                        id: Some(r),
                        headers: vec![],
                    },
                )
                .unwrap();
            }
            tokio::spawn(async move {
                let _keep = f;
                std::future::pending::<()>().await;
            });
        } else {
            let mut f = join(&node, k).await;
            healthy.push(tokio::spawn(async move { f.until_disconnect().await }));
        }
    }
    assert_eq!(node.peer_count(), usize::from(n));
    let t = Instant::now();
    let report = node.shutdown().await;
    let took = t.elapsed();
    assert_eq!(node.peer_count(), 0);
    for h in healthy {
        assert_eq!(h.await.unwrap(), DisconnectReason::Quitting);
    }
    // no new connection after shutdown
    let (a, _b) = duplex(1024);
    assert!(node.attach(a, None).await.is_err());
    (took, report)
}

#[tokio::test]
async fn shutdown_with_50_peers_closes_every_one_within_the_bound() {
    let (took, r) = shutdown_trial(50, 0, cfg()).await;
    assert_eq!((r.closed, r.aborted), (50, 0));
    assert!(took < Duration::from_secs(2), "{took:?}");
}

#[tokio::test]
async fn shutdown_aborts_peers_that_stopped_reading() {
    // Disconnect writes may take 5 s, but the grace time is 300 ms: stalled sessions are aborted.
    let mut c = cfg();
    c.disconnect_timeout = Duration::from_secs(5);
    c.shutdown_grace = Duration::from_millis(300);
    let (took, r) = shutdown_trial(50, 7, c).await;
    assert_eq!((r.closed, r.aborted), (43, 7));
    assert!(took < Duration::from_millis(900), "{took:?}");
}

/// An in-memory session has no socket address, and a peer that is already gone has none either.
/// The pool must not give each such peer its own verify budget.
#[tokio::test]
async fn a_session_without_a_socket_address_has_no_remote_ip() {
    let (node, _events) = Peers::new(cfg(), key(1));
    let k2 = key(2);
    let k3 = key(3);
    let _a = join(&node, k2).await;
    let _b = join(&node, k3).await;
    assert_eq!(node.remote_ip(&peer_id(&k2)), None);
    assert_eq!(node.remote_ip(&peer_id(&k3)), None);
    assert_eq!(node.remote_ip(&peer_id(&key(9))), None);
}

#[tokio::test]
async fn disconnect_all_closes_sessions_but_still_accepts_new_ones() {
    let (node, _events) = Peers::new(cfg(), key(1));
    let mut f = join(&node, key(2)).await;
    let r = node.disconnect_all().await;
    assert_eq!((r.closed, r.aborted), (1, 0));
    assert_eq!(f.until_disconnect().await, DisconnectReason::Quitting);
    assert_eq!(node.peer_count(), 0);
    // not marked closed: a later start accepts again
    let _f2 = join(&node, key(3)).await;
    assert_eq!(node.peer_count(), 1);
}

/// The gate: 100 trials, p99 at or under 5 s. Ignored by default (about a minute in debug).
#[tokio::test]
#[ignore = "100 trials of 50 peers"]
async fn shutdown_100_trials_p99_under_5s() {
    let mut times = Vec::new();
    for _ in 0..100 {
        let (took, r) = shutdown_trial(50, 0, cfg()).await;
        assert_eq!(r.aborted, 0);
        times.push(took);
    }
    times.sort();
    let p99 = times[98];
    println!(
        "shutdown, 50 peers, 100 trials: p50 {:?} p99 {:?} max {:?}",
        times[49], p99, times[99]
    );
    assert!(p99 <= Duration::from_secs(5));
}

#[tokio::test]
async fn handshake_is_bounded_and_status_is_validated() {
    let mut c = cfg();
    c.handshake_timeout = Duration::from_millis(200);
    let (node, mut rx) = Peers::new(c, key(1));
    // a peer that opens the pipe and says nothing
    let (a, _silent) = duplex(1024);
    let t = Instant::now();
    assert!(matches!(
        node.attach(a, None).await,
        Err(NetError::Timeout("handshake"))
    ));
    assert!(t.elapsed() < Duration::from_secs(2));
    assert_eq!(node.peer_count(), 0);

    // wrong network id and wrong genesis are refused, with a Disconnect to the peer
    let (r, f) = join_with(&node, key(2), both(), 64 * 1024, |v| status(v, 1)).await;
    assert!(matches!(
        r,
        Err(NetError::Status(eth::status62::StatusError::NetworkId {
            got: 1,
            ..
        }))
    ));
    assert!(
        f.is_err() || f.unwrap().until_disconnect().await == DisconnectReason::SubprotocolError
    );
    let (r, _) = join_with(&node, key(3), both(), 64 * 1024, |v| {
        alloy_rlp::encode(Status62 {
            version: u32::try_from(v).unwrap(),
            network_id: NET,
            td: U256::ZERO,
            head: B256::ZERO,
            genesis: B256::repeat_byte(1),
        })
    })
    .await;
    assert!(matches!(
        r,
        Err(NetError::Status(eth::status62::StatusError::Genesis { .. }))
    ));
    // no common eth version
    let (r, _) = join_with(&node, key(4), vec![Cap::eth(63)], 64 * 1024, |v| {
        status(v, NET)
    })
    .await;
    assert!(r.is_err());
    assert_eq!(node.peer_count(), 0);

    // a ForkID of any value does not keep a peer out
    let (r, f) = join_with(&node, key(5), both(), 64 * 1024, |v| {
        let mut b = status(v, NET);
        let fork_id = [
            0xcau8, 0x84, 0xde, 0xad, 0xbe, 0xef, 0x84, 0x00, 0x00, 0x00, 0x2a,
        ];
        b.extend_from_slice(&fork_id);
        b[1] += u8::try_from(fork_id.len()).unwrap();
        b
    })
    .await;
    assert_eq!(r.unwrap(), peer_id(&key(5)));
    drop(f.unwrap());
    assert!(matches!(
        next_event(&mut rx).await,
        Event::Connected {
            rank: 5,
            version: 101,
            inbound: true,
            ..
        }
    ));
}

#[tokio::test]
async fn both_framings_work_per_session() {
    let (node, mut rx) = Peers::new(cfg(), key(1));
    // a modern peer: eth/101, request ids
    let mut modern = join(&node, key(2)).await;
    modern
        .send(
            codes::GET_BLOCK_HEADERS,
            &headers_request(Framing::RequestId, 77),
        )
        .await;
    let (_, m) = next_msg(&mut rx).await;
    assert!(matches!(m, Message::GetBlockHeaders { id: Some(77), .. }));
    // a legacy peer: only eth/100, bare
    let (r, f) = join_with(&node, key(3), vec![Cap::eth(100)], 64 * 1024, |v| {
        status(v, NET)
    })
    .await;
    r.unwrap();
    let mut legacy = f.unwrap();
    legacy
        .send(codes::GET_BLOCK_HEADERS, &headers_request(Framing::Bare, 0))
        .await;
    let (p, m) = next_msg(&mut rx).await;
    assert_eq!(p, peer_id(&key(3)));
    assert!(matches!(m, Message::GetBlockHeaders { id: None, .. }));
    // replies use each peer's framing
    let reply = |id| Message::BlockHeaders {
        id,
        headers: vec![],
    };
    node.send(&peer_id(&key(2)), reply(Some(77))).unwrap();
    node.send(&peer_id(&key(3)), reply(None)).unwrap();
    let (c, body) = modern.recv().await.unwrap();
    assert_eq!((c, body), (codes::BLOCK_HEADERS, vec![0xc2, 0x4d, 0xc0]));
    let (c, body) = legacy.recv().await.unwrap();
    assert_eq!((c, body), (codes::BLOCK_HEADERS, vec![0xc0]));
    // a message that does not fit the session's framing is not sent
    assert!(node.send(&peer_id(&key(3)), reply(Some(1))).is_ok()); // queued; encode fails inside the session and is skipped
    assert!(matches!(
        node.send(&PeerId::ZERO, reply(None)),
        Err(NetError::UnknownPeer)
    ));
}

#[tokio::test]
async fn bft_messages_are_delivered_once_to_the_app_and_once_to_each_peer() {
    let (node, mut rx) = Peers::new(cfg(), key(1));
    let mut f: Vec<Fake> = Vec::new();
    for i in 0..3 {
        f.push(join(&node, key(10 + i)).await);
    }
    let ids: Vec<PeerId> = (0..3).map(|i| peer_id(&key(10 + i))).collect();

    // our own vote: one copy per peer, a second broadcast sends nothing
    let mine = vote(1);
    assert_eq!(node.broadcast_bft(&mine), 3);
    assert_eq!(node.broadcast_bft(&mine), 0);
    for p in &mut f {
        let (c, body) = p.recv().await.unwrap();
        assert_eq!((c, body), (codes::VOTE, mine.encode_body()));
    }

    // peer 0 sends vote 2; peers 1 and 2 send the same bytes. The app gets it once.
    let v2 = vote(2);
    for p in &mut f {
        p.send(codes::VOTE, &v2.encode_body()).await;
    }
    // a marker after them proves they were all processed
    f[2].send(
        codes::GET_BLOCK_HEADERS,
        &headers_request(Framing::RequestId, 1),
    )
    .await;
    let mut got = Vec::new();
    loop {
        let (peer, m) = next_msg(&mut rx).await;
        if matches!(m, Message::GetBlockHeaders { .. }) {
            break;
        }
        got.push((peer, m));
    }
    assert_eq!(got, vec![(ids[0], Message::Bft(v2.clone()))]);
    // after verification the app relays it: all three already know it, nobody gets it again
    assert_eq!(node.relay_bft(&v2, &ids[0]), 0);
    // a vote that only peer 0 sent goes to the other two
    let v3 = vote(3);
    f[0].send(codes::VOTE, &v3.encode_body()).await;
    let (_, m) = next_msg(&mut rx).await;
    assert_eq!(m, Message::Bft(v3.clone()));
    assert_eq!(node.relay_bft(&v3, &ids[0]), 2);
    for p in &mut f[1..] {
        assert_eq!(p.recv().await.unwrap(), (codes::VOTE, v3.encode_body()));
    }
    assert_eq!(node.relay_bft(&v3, &ids[0]), 0);
}

#[tokio::test]
async fn trusted_peers_get_preference_but_not_leniency() {
    let (node, mut rx) = Peers::new(cfg(), key(1));
    let trusted = peer_id(&key(20));
    node.add_trusted(trusted);

    // 1. a trusted peer sending an undecodable data-plane message is disconnected
    let mut t = join(&node, key(20)).await;
    t.send(codes::GET_BLOCK_HEADERS, &[0x80, 0x80, 0xff]).await;
    assert_eq!(
        t.until_disconnect().await,
        DisconnectReason::SubprotocolError
    );
    expect_disconnected(&mut rx, trusted).await;
    assert_eq!(node.peer_count(), 0);

    // 2. so is one that sends a frame above its size cap (a 2 KiB vote; the cap is 1 KiB)
    let mut t = join(&node, key(20)).await;
    t.send(codes::VOTE, &vec![0u8; 2048]).await;
    assert_eq!(
        t.until_disconnect().await,
        DisconnectReason::SubprotocolError
    );
    expect_disconnected(&mut rx, trusted).await;

    // 3. malformed votes are scored, not fatal one by one: nine are tolerated, about ten end
    //    the session, and the trusted peer is not banned: it connects again at once
    let mut t = join(&node, key(20)).await;
    for _ in 0..9 {
        t.send(codes::VOTE, &[0xc0]).await;
    }
    t.send(
        codes::GET_BLOCK_HEADERS,
        &headers_request(Framing::RequestId, 5),
    )
    .await;
    assert!(matches!(
        next_msg(&mut rx).await.1,
        Message::GetBlockHeaders { id: Some(5), .. }
    ));
    // (the score decays 10 points a minute, so the tenth message is a hair short of 100: send a few more)
    for _ in 0..3 {
        t.send(codes::VOTE, &[0xc0]).await;
    }
    assert_eq!(
        t.until_disconnect().await,
        DisconnectReason::SubprotocolError
    );
    expect_disconnected(&mut rx, trusted).await;
    let t = join(&node, key(20)).await;
    drop(t);

    // 4. an ordinary peer with the same behaviour is banned on top of being disconnected
    let ordinary = peer_id(&key(21));
    let mut o = join(&node, key(21)).await;
    for _ in 0..12 {
        o.send(codes::VOTE, &[0xc0]).await;
    }
    assert_eq!(
        o.until_disconnect().await,
        DisconnectReason::SubprotocolError
    );
    expect_disconnected(&mut rx, ordinary).await;
    let (r, _) = join_with(&node, key(21), both(), 64 * 1024, |v| status(v, NET)).await;
    assert!(
        matches!(r, Err(NetError::Rejected(DisconnectReason::UselessPeer))),
        "{r:?}"
    );
}

#[tokio::test]
async fn trusted_peer_takes_a_slot_from_an_ordinary_peer() {
    let mut c = cfg();
    c.max_peers = 2;
    let (node, mut rx) = Peers::new(c, key(1));
    node.add_static(peer_id(&key(30)));
    let mut a = join(&node, key(10)).await;
    let _b = join(&node, key(11)).await;
    // full: an ordinary third peer is refused
    let (r, _) = join_with(&node, key(12), both(), 64 * 1024, |v| status(v, NET)).await;
    assert!(matches!(
        r,
        Err(NetError::Rejected(DisconnectReason::TooManyPeers))
    ));
    // the static peer evicts the newest ordinary one (key 11)
    let _s = join(&node, key(30)).await;
    assert_eq!(node.peer_count(), 2);
    assert!(
        node.peer_ids().contains(&peer_id(&key(30)))
            && node.peer_ids().contains(&peer_id(&key(10)))
    );
    // the older ordinary peer was not touched
    a.send(
        codes::GET_BLOCK_HEADERS,
        &headers_request(Framing::RequestId, 3),
    )
    .await;
    assert_eq!(next_msg(&mut rx).await.0, peer_id(&key(10)));
}

/// the app reports the sender of BFT messages it found invalid. A few are tolerated, a run
/// of them ends the session and bans the node id, as a wire offence does.
#[tokio::test]
async fn invalid_bft_messages_reported_by_the_app_end_the_session() {
    use xone_primitives::limits::Offence;
    let (node, mut rx) = Peers::new(cfg(), key(1));
    let id = peer_id(&key(30));
    let mut f = join(&node, key(30)).await;
    for _ in 0..9 {
        assert!(!node.report(&id, Offence::Malformed));
    }
    assert_eq!(node.peer_count(), 1);
    let mut ended = false;
    for _ in 0..3 {
        ended |= node.report(&id, Offence::Malformed);
    }
    assert!(ended);
    assert_eq!(
        f.until_disconnect().await,
        DisconnectReason::SubprotocolError
    );
    expect_disconnected(&mut rx, id).await;
    let (r, _) = join_with(&node, key(30), both(), 64 * 1024, |v| status(v, NET)).await;
    assert!(
        matches!(r, Err(NetError::Rejected(DisconnectReason::UselessPeer))),
        "{r:?}"
    );
}

#[tokio::test]
async fn per_peer_queues_are_bounded() {
    // the app never reads events (capacity 1), so requests pile up in the peer's own queue
    let mut c = cfg();
    c.event_queue = 1;
    let (node, _rx) = Peers::new(c, key(1));
    let mut f = join(&node, key(2)).await;
    // Q7: 8 requests we must serve; the 9th is a flood
    for i in 0..9 {
        f.send(
            codes::GET_BLOCK_HEADERS,
            &headers_request(Framing::RequestId, i),
        )
        .await;
    }
    assert_eq!(
        f.until_disconnect().await,
        DisconnectReason::SubprotocolError
    );
}

/// Many peers' large answers while the app reads nothing. The shared path holds at most
/// `event_bytes` and the rest waits in each peer's own queue; once the app reads, every answer
/// arrives and the budget returns to 0.
#[tokio::test]
async fn shared_event_path_holds_at_most_its_byte_budget() {
    const PEERS: u8 = 8;
    const EACH: usize = 4;
    const BUDGET: usize = 1 << 20;
    let mut c = cfg();
    c.event_bytes = BUDGET;
    let (node, mut rx) = Peers::new(c, key(1));
    let body = alloy_rlp::encode(alloy_primitives::Bytes::from(vec![0u8; 256 << 10]));
    let mut fakes = Vec::new();
    for i in 0..PEERS {
        let mut f = join(&node, key(40 + i)).await;
        for _ in 0..EACH {
            f.send(codes::NODE_DATA, &body).await;
        }
        fakes.push(f);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let queued = rx.len();
    let mut msgs = Vec::new();
    for _ in 0..queued {
        if let Ok(Event::Message { msg, .. }) = rx.try_recv() {
            msgs.push(msg);
        }
    }
    let held = msgs.len() * body.len();
    assert!(held > 0, "no answer reached the app");
    assert!(
        held <= BUDGET,
        "the shared path held {} KiB of {} answers, budget {} KiB",
        held >> 10,
        msgs.len(),
        BUDGET >> 10
    );
    let mut got = msgs.len();
    while got < usize::from(PEERS) * EACH {
        if let Event::Message { msg, .. } = next_event(&mut rx).await {
            assert!(matches!(msg, Message::Opaque { code, .. } if code == codes::NODE_DATA));
            got += 1;
        }
    }
    assert_eq!(node.peer_count(), usize::from(PEERS), "a peer was dropped");
    assert_eq!(node.event_bytes(), 0, "bytes leaked");
    drop(fakes);
}

/// A `subscribe` watcher that nothing reads holds at most `event_bytes` of message bodies;
/// past that its messages are skipped, it stays subscribed, and the main path gets every message.
#[tokio::test]
async fn unread_watcher_holds_at_most_its_byte_budget() {
    const EACH: usize = 12;
    const BUDGET: usize = 1 << 20;
    let mut c = cfg();
    c.event_bytes = BUDGET;
    let (node, mut rx) = Peers::new(c, key(1));
    let mut watcher = node.subscribe();
    let body = alloy_rlp::encode(alloy_primitives::Bytes::from(vec![0u8; 256 << 10]));
    let mut f = join(&node, key(60)).await;
    for _ in 0..EACH {
        f.send(codes::NODE_DATA, &body).await;
    }
    let mut got = 0;
    while got < EACH {
        if let Event::Message { msg, .. } = next_event(&mut rx).await {
            assert!(matches!(msg, Message::Opaque { code, .. } if code == codes::NODE_DATA));
            got += 1;
        }
    }
    let mut watched = 0;
    while let Ok(ev) = watcher.try_recv() {
        if let Event::Message { .. } = ev {
            watched += 1;
        }
    }
    let held = watched * body.len();
    assert!(watched > 0, "no answer reached the watcher");
    assert!(
        held <= BUDGET,
        "the watcher held {} KiB of {watched} answers, budget {} KiB",
        held >> 10,
        BUDGET >> 10
    );
    // the drained watcher is still subscribed and gets the next message
    f.send(codes::NODE_DATA, &body).await;
    let _ = next_msg(&mut rx).await;
    loop {
        let ev = timeout(T, watcher.recv())
            .await
            .expect("watcher timed out")
            .expect("watcher was dropped");
        if let Event::Message { .. } = ev {
            break;
        }
    }
    assert_eq!(node.peer_count(), 1, "the peer was dropped");
    drop(f);
}

/// when the app is slow, `PooledTransactions` answers are shed like tx gossip. Run 15 on
/// Ethereum mainnet: peers answering our own `GetPooledTransactions` filled the 64-slot response
/// queue during an app stall and were dropped for `RateExceeded`, several at once.
#[tokio::test]
async fn pooled_transactions_during_an_app_stall_do_not_drop_the_peer() {
    let mut c = cfg();
    c.event_queue = 1;
    let (node, _rx) = Peers::new(c, key(1));
    let mut f = join(&node, key(2)).await;
    let (code, body) = eth::encode(
        Framing::RequestId,
        &Message::PooledTransactions {
            id: Some(1),
            txs: vec![],
        },
    )
    .unwrap();
    for _ in 0..400 {
        f.send(code, &body).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(node.peer_count(), 1, "the peer was dropped");
}

/// HUNT H69: an app stall (chain service awaiting an import) leaves the shared event channel full;
/// one honest NewBlockHashes per 2 s block then overflows the 16-slot Block queue. The overflow is
/// shed like tx gossip, not scored, so the announcer is neither dropped nor banned.
#[tokio::test(start_paused = true)]
async fn hunt_h69_block_announcements_during_an_app_stall_do_not_ban_the_peer() {
    let mut c = cfg();
    c.event_queue = 1;
    c.idle_timeout = Duration::from_secs(3600);
    c.ping_interval = Duration::from_secs(3600);
    c.pong_timeout = Duration::from_secs(3600);
    let (node, _rx) = Peers::new(c, key(1));
    let mut f = join(&node, key(2)).await;
    let mut dropped_at = None;
    for i in 0..60u64 {
        let ann = Message::NewBlockHashes(vec![eth::BlockAnnounce {
            hash: B256::from(U256::from(1000 + i)),
            number: 1000 + i,
        }]);
        let (code, body) = eth::encode(Framing::RequestId, &ann).unwrap();
        if f.conn.send(code, &body).await.is_err() {
            dropped_at.get_or_insert(i);
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        if node.peer_count() == 0 {
            dropped_at.get_or_insert(i + 1);
            break;
        }
    }
    assert_eq!(
        dropped_at, None,
        "an honest announcer was dropped during a 2-minute app stall"
    );
    drop(f);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (r, _) = join_with(&node, key(2), both(), 64 * 1024, |v| status(v, NET)).await;
    assert!(r.is_ok(), "the honest peer is banned: rejoin refused {r:?}");
}

/// snap/1 and xpre/1 sit after the 229 eth codes in name order; a peer that shares only snap/1
/// (geth) gets snap at 229 and never an xpre/1 frame; a request reaches the app as `Message::Sub`,
/// an answer only when it answers our request.
#[tokio::test]
async fn snap_and_xpre_codes_follow_eth() {
    use xone_net::rlpx::Sub;
    let (node, mut rx) = Peers::new(cfg(), key(1));
    // an xOne peer: both capabilities
    let mut caps = both();
    caps.extend([Sub::Snap.cap(), Sub::Xpre.cap()]);
    let (r, f) = join_with(&node, key(2), caps, 64 * 1024, |v| status(v, NET)).await;
    let (xone, mut f) = (r.unwrap(), f.unwrap());
    assert_eq!(f.conn.subs, vec![(Sub::Snap, 229), (Sub::Xpre, 237)]);
    match next_event(&mut rx).await {
        Event::Connected { subs, .. } => assert_eq!(subs, vec![Sub::Snap, Sub::Xpre]),
        e => panic!("{e:?}"),
    }
    f.conn.send(229 + 2, b"\xc1\x01").await.unwrap(); // snap GetStorageRanges
    f.conn.send(237, b"\xc1\x07").await.unwrap(); // xpre GetPreimages
    let (_, m) = next_msg(&mut rx).await;
    assert_eq!(
        m,
        Message::Sub {
            sub: Sub::Snap,
            code: 2,
            body: vec![0xc1, 0x01].into()
        }
    );
    let (_, m) = next_msg(&mut rx).await;
    assert!(matches!(
        m,
        Message::Sub {
            sub: Sub::Xpre,
            code: 0,
            ..
        }
    ));
    node.send(
        &xone,
        Message::Sub {
            sub: Sub::Xpre,
            code: 1,
            body: vec![0xc0].into(),
        },
    )
    .unwrap();
    assert_eq!(f.recv().await.unwrap(), (238, vec![0xc0]));
    // A snap answer reaches the app only for a request this node sent
    f.conn.send(229 + 1, b"\xc1\x06").await.unwrap(); // AccountRange id 6, never asked
    node.send(
        &xone,
        Message::Sub {
            sub: Sub::Snap,
            code: 0,
            body: vec![0xc1, 0x05].into(),
        },
    )
    .unwrap();
    assert_eq!(f.recv().await.unwrap(), (229, vec![0xc1, 0x05]));
    f.conn.send(229 + 1, b"\xc1\x05").await.unwrap();
    let (_, m) = next_msg(&mut rx).await;
    assert_eq!(
        m,
        Message::Sub {
            sub: Sub::Snap,
            code: 1,
            body: vec![0xc1, 0x05].into()
        }
    );

    // a geth-like peer: snap/1 only
    let mut caps = both();
    caps.push(Sub::Snap.cap());
    let (r, f) = join_with(&node, key(3), caps, 64 * 1024, |v| status(v, NET)).await;
    let (geth, mut f) = (r.unwrap(), f.unwrap());
    assert_eq!(f.conn.subs, vec![(Sub::Snap, 229)]);
    for (sub, code) in [(Sub::Xpre, 1), (Sub::Snap, 3)] {
        node.send(
            &geth,
            Message::Sub {
                sub,
                code,
                body: vec![0xc0].into(),
            },
        )
        .unwrap();
    }
    // the xpre frame was not sent: the first frame is the snap answer
    assert_eq!(f.recv().await.unwrap(), (232, vec![0xc0]));
}

// ---- required blocks (--eth.requiredblocks; geth eth/handler.go) ----

fn hdr(number: u64, salt: u8) -> xone_primitives::Header {
    xone_primitives::Header {
        number,
        extra_data: vec![salt].into(),
        ..Default::default()
    }
}

fn required_cfg(entries: &[(u64, B256)]) -> Config {
    let mut c = cfg();
    c.required_blocks = entries.to_vec();
    c.required_timeout = Duration::from_millis(400);
    c
}

/// The challenge of the node as `(number, id)`.
async fn read_challenge(f: &mut Fake, framing: Framing) -> (u64, Option<u64>) {
    let (code, body) = f.recv().await.unwrap();
    assert_eq!(code, codes::GET_BLOCK_HEADERS);
    match eth::decode(framing, code, &body).unwrap() {
        Message::GetBlockHeaders {
            id,
            query:
                GetHeaders {
                    origin: Origin::Number(n),
                    amount: 1,
                    skip: 0,
                    reverse: false,
                },
        } => (n, id),
        m => panic!("not a one-header challenge: {m:?}"),
    }
}

async fn answer(
    f: &mut Fake,
    framing: Framing,
    id: Option<u64>,
    headers: Vec<xone_primitives::Header>,
) {
    let body = eth::encode(framing, &Message::BlockHeaders { id, headers })
        .unwrap()
        .1;
    f.send(codes::BLOCK_HEADERS, &body).await;
}

#[tokio::test]
async fn a_peer_with_the_required_hashes_stays_and_the_app_never_sees_the_answers() {
    let (a, b) = (hdr(5, 1), hdr(9, 2));
    let (node, mut rx) = Peers::new(required_cfg(&[(5, a.hash()), (9, b.hash())]), key(1));
    let mut f = join(&node, key(2)).await;
    let (n, id) = read_challenge(&mut f, Framing::RequestId).await;
    assert_eq!(n, 5);
    answer(&mut f, Framing::RequestId, id, vec![a]).await;
    let (n, id) = read_challenge(&mut f, Framing::RequestId).await;
    assert_eq!(n, 9);
    answer(&mut f, Framing::RequestId, id, vec![b]).await;
    // a later request of the peer reaches the app, the answers did not
    f.send(
        codes::GET_BLOCK_HEADERS,
        &headers_request(Framing::RequestId, 7),
    )
    .await;
    let (_, m) = next_msg(&mut rx).await;
    assert!(
        matches!(m, Message::GetBlockHeaders { id: Some(7), .. }),
        "{m:?}"
    );
    assert_eq!((node.peer_count(), node.required_refused()), (1, 0));
}

#[tokio::test]
async fn a_peer_with_another_hash_at_a_required_height_is_dropped_with_reason_3() {
    let (node, mut rx) = Peers::new(required_cfg(&[(5, hdr(5, 1).hash())]), key(1));
    let mut f = join(&node, key(2)).await;
    let (_, id) = read_challenge(&mut f, Framing::RequestId).await;
    answer(&mut f, Framing::RequestId, id, vec![hdr(5, 99)]).await;
    assert_eq!(f.until_disconnect().await, DisconnectReason::UselessPeer);
    expect_disconnected(&mut rx, peer_id(&key(2))).await;
    assert_eq!((node.peer_count(), node.required_refused()), (0, 1));
}

#[tokio::test]
async fn a_legacy_eth100_peer_is_challenged_without_a_request_id() {
    let (node, mut rx) = Peers::new(required_cfg(&[(5, hdr(5, 1).hash())]), key(1));
    let (r, f) = join_with(&node, key(3), vec![Cap::eth(100)], 64 * 1024, |v| {
        status(v, NET)
    })
    .await;
    r.unwrap();
    let mut f = f.unwrap();
    let (n, id) = read_challenge(&mut f, Framing::Bare).await;
    assert_eq!((n, id), (5, None));
    answer(&mut f, Framing::Bare, None, vec![hdr(5, 98)]).await;
    assert_eq!(f.until_disconnect().await, DisconnectReason::UselessPeer);
    expect_disconnected(&mut rx, peer_id(&key(3))).await;
    assert_eq!(node.required_refused(), 1);
}

#[tokio::test]
async fn a_peer_that_has_not_reached_the_height_is_kept() {
    let (node, _rx) = Peers::new(required_cfg(&[(5, hdr(5, 1).hash())]), key(1));
    let mut f = join(&node, key(2)).await;
    let (_, id) = read_challenge(&mut f, Framing::RequestId).await;
    answer(&mut f, Framing::RequestId, id, vec![]).await;
    tokio::time::sleep(Duration::from_millis(700)).await; // past the timeout
    assert_eq!((node.peer_count(), node.required_refused()), (1, 0));
}

#[tokio::test]
async fn a_peer_that_does_not_answer_is_dropped_at_the_timeout() {
    let (node, mut rx) = Peers::new(required_cfg(&[(5, hdr(5, 1).hash())]), key(1));
    let mut f = join(&node, key(2)).await;
    let _ = read_challenge(&mut f, Framing::RequestId).await;
    let t = Instant::now();
    assert_eq!(f.until_disconnect().await, DisconnectReason::UselessPeer);
    assert!(t.elapsed() < Duration::from_secs(5));
    expect_disconnected(&mut rx, peer_id(&key(2))).await;
    assert_eq!(node.required_refused(), 1);
}

#[tokio::test]
async fn no_required_blocks_means_no_challenge() {
    let (node, mut rx) = Peers::new(cfg(), key(1));
    let mut f = join(&node, key(2)).await;
    f.send(
        codes::GET_BLOCK_HEADERS,
        &headers_request(Framing::RequestId, 7),
    )
    .await;
    let (_, m) = next_msg(&mut rx).await;
    assert!(matches!(m, Message::GetBlockHeaders { id: Some(7), .. }));
}

/// Node permissioning: an unlisted node is refused in and out, and removing a
/// connected peer from the list closes it at once.
#[tokio::test]
async fn allowlist_refuses_unlisted_nodes_in_and_out() {
    let (node, _rx) = Peers::new(cfg(), key(1));
    node.set_allowlist(Some(vec![peer_id(&key(2))]));
    // inbound from an unlisted node
    let (r, _) = join_with(&node, key(3), both(), 64 * 1024, |v| status(v, NET)).await;
    assert!(matches!(
        r,
        Err(NetError::Rejected(DisconnectReason::UselessPeer))
    ));
    // outbound to an unlisted node: refused before any socket
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 9));
    assert!(matches!(
        node.dial(addr, peer_id(&key(3))).await,
        Err(NetError::Rejected(DisconnectReason::UselessPeer))
    ));
    // a listed node connects
    let mut f = join(&node, key(2)).await;
    assert_eq!(node.peer_count(), 1);
    // removed at runtime: closed within one second
    let t0 = Instant::now();
    node.set_allowlist(Some(Vec::new()));
    assert_eq!(f.until_disconnect().await, DisconnectReason::UselessPeer);
    assert!(t0.elapsed() < Duration::from_secs(1));
    assert_eq!(node.peer_count(), 0);
    // off again: anyone may connect
    node.set_allowlist(None);
    assert!(node.is_allowed(&peer_id(&key(3))));
    let _g = join(&node, key(3)).await;
}

/// geth `RemovePeer` and `RemoveTrustedPeer`: removing a static peer closes its
/// session with `Requested`; removing trust leaves the session up.
#[tokio::test]
async fn remove_static_closes_and_remove_trusted_keeps_the_session() {
    let (node, _rx) = Peers::new(cfg(), key(1));
    node.add_static(peer_id(&key(2)));
    node.add_trusted(peer_id(&key(3)));
    let mut a = join(&node, key(2)).await;
    let _b = join(&node, key(3)).await;
    node.remove_trusted(&peer_id(&key(3)));
    assert_eq!(node.peer_count(), 2);
    assert!(node.remove_static(&peer_id(&key(2))));
    assert_eq!(a.until_disconnect().await, DisconnectReason::Requested);
    assert_eq!(node.peer_ids(), vec![peer_id(&key(3))]);
    assert!(!node.remove_static(&peer_id(&key(2))));
}

/// A ping-test node: pings every 100 ms, a Pong may take 200 ms, and silence alone would take
/// 10 s, so a drop within a second can only come from a missing Pong.
fn ping_cfg() -> Config {
    let mut c = cfg();
    c.ping_interval = Duration::from_millis(100);
    c.pong_timeout = Duration::from_millis(200);
    c.idle_timeout = Duration::from_secs(10);
    c
}

#[tokio::test]
async fn an_idle_peer_that_answers_pings_stays_and_traffic_flows() {
    let (node, mut rx) = Peers::new(ping_cfg(), key(1));
    let mut f = join(&node, key(30)).await;
    // the fake reads (and so answers each Ping) on a task of its own
    let (tx, mut got) = tokio::sync::mpsc::channel(16);
    let reader = tokio::spawn(async move {
        while let Ok(m) = f.conn.recv().await {
            if tx.send(m).await.is_err() {
                break;
            }
        }
    });
    // many ping windows with no eth traffic at all
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(node.peer_count(), 1);
    while let Ok(e) = rx.try_recv() {
        assert!(!matches!(e, Event::Disconnected { .. }), "dropped: {e:?}");
    }
    // BFT traffic still goes through while pings run
    let v = vote(7);
    assert_eq!(node.broadcast_bft(&v), 1);
    let m = timeout(T, got.recv()).await.unwrap().unwrap();
    assert_eq!(m, (codes::VOTE, v.encode_body()));
    reader.abort();
}

#[tokio::test]
async fn a_peer_that_never_answers_pings_is_dropped_even_while_it_talks() {
    let (node, mut rx) = Peers::new(ping_cfg(), key(1));
    let mut f = join(&node, key(31)).await;
    let who = peer_id(&key(31));
    let start = Instant::now();
    // the fake sends votes every 50 ms but never reads, so no Pong ever goes back
    let talker = tokio::spawn(async move {
        for i in 0.. {
            if f.conn
                .send(codes::VOTE, &vote(100 + i).encode_body())
                .await
                .is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    expect_disconnected(&mut rx, who).await;
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    talker.abort();
}

/// each side reports the other's Hello name and caps, the direction, address and trust.
#[tokio::test]
async fn snapshot_reports_direction_caps_address_and_trust() {
    let (a, _ea) = Peers::new(Config::new("node-a/v1", NET, genesis()), key(1));
    let (b, _eb) = Peers::new(Config::new("node-b/v2", NET, genesis()), key(2));
    b.add_trusted(a.id());
    let ls = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ls.local_addr().unwrap();
    let acc = {
        let a = a.clone();
        tokio::spawn(async move {
            let (tcp, _) = ls.accept().await.unwrap();
            a.accept(tcp).await
        })
    };
    assert_eq!(b.dial(addr, a.id()).await.unwrap(), a.id());
    assert_eq!(acc.await.unwrap().unwrap(), b.id());

    let sa = a.snapshot();
    assert_eq!(sa.len(), 1);
    let p = &sa[0];
    assert_eq!(
        (p.id, p.name.as_str(), p.inbound, p.trusted),
        (b.id(), "node-b/v2", true, false)
    );
    assert_eq!(p.remote.unwrap().ip(), addr.ip());
    assert!(
        p.caps
            .iter()
            .any(|c| c == &format!("eth/{}", p.eth_version)),
        "{:?}",
        p.caps
    );

    let sb = b.snapshot();
    assert_eq!(sb.len(), 1);
    let p = &sb[0];
    assert_eq!(
        (p.id, p.name.as_str(), p.inbound, p.trusted),
        (a.id(), "node-a/v1", false, true)
    );
    assert_eq!(p.remote, Some(addr));
    assert_eq!(p.eth_version, sa[0].eth_version);
}

/// Polls `node`'s meter until `ok` holds.
async fn meter_until(
    node: &Peers,
    ok: impl Fn(&xone_net::peers::meter::MeterSnapshot) -> bool,
) -> xone_net::peers::meter::MeterSnapshot {
    let end = Instant::now() + T;
    loop {
        let m = node.meter();
        if ok(&m) {
            return m;
        }
        assert!(Instant::now() < end, "meter never matched: {m:?}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn eth_traffic(m: &xone_net::peers::meter::MeterSnapshot) -> (u64, u64, u64, u64) {
    let t = m.traffic.iter().find(|t| t.0 == "eth").unwrap();
    (t.1, t.2, t.3, t.4)
}

/// frame bytes and messages per protocol, handshakes, disconnect reasons by side and
/// queue pressure; churn adds no series.
#[tokio::test]
async fn meter_counts_traffic_lifecycle_and_pressure() {
    use xone_net::rlpx::{encode_frame, BASE_LEN};
    let mut c = cfg();
    c.outbound_queue = 2;
    let (node, _rx) = Peers::new(c, key(1));
    let mut f = join(&node, key(2)).await;
    let m0 = node.meter();
    assert_eq!(m0.handshakes.iter().find(|h| h.0 == "ok").unwrap().1, 1);
    let (i0, im0, e0, em0) = eth_traffic(&m0);

    // known egress: one BlockHeaders answer
    let msg = Message::BlockHeaders {
        id: Some(7),
        headers: vec![],
    };
    let (code, body) = eth::encode(Framing::RequestId, &msg).unwrap();
    let want = u64::try_from(encode_frame(BASE_LEN + code, &body, true).unwrap().len()).unwrap();
    node.send(&peer_id(&key(2)), msg).unwrap();
    assert_eq!(f.recv().await.unwrap().0, code);
    let m = meter_until(&node, |m| eth_traffic(m).3 > em0).await;
    assert_eq!(eth_traffic(&m).2 - e0, want);
    assert_eq!(eth_traffic(&m).3 - em0, 1);

    // known ingress: one empty Transactions message
    let want = u64::try_from(
        encode_frame(BASE_LEN + codes::TRANSACTIONS, &[0xc0], true)
            .unwrap()
            .len(),
    )
    .unwrap();
    f.send(codes::TRANSACTIONS, &[0xc0]).await;
    let m = meter_until(&node, |m| eth_traffic(m).1 > im0).await;
    assert_eq!((eth_traffic(&m).0 - i0, eth_traffic(&m).1 - im0), (want, 1));

    // a remote Disconnect is counted under its reason and side
    f.conn
        .disconnect(DisconnectReason::TooManyPeers)
        .await
        .unwrap();
    meter_until(&node, |m| {
        m.disconnects
            .contains(&("too_many_peers", "remote", "other", 1))
    })
    .await;

    // a protocol failure is a local disconnect with its own reason
    let mut g = join(&node, key(3)).await;
    g.send(codes::TRANSACTIONS, &[0xff, 0x00]).await;
    let r = g.until_disconnect().await;
    let label = xone_net::peers::meter::reason_label(r);
    let m = meter_until(&node, |m| {
        m.disconnects.iter().any(|d| d.0 == label && d.1 == "local")
    })
    .await;
    assert_eq!(m.out_queue_full, 0, "protocol failure is not overload");

    // overload: a peer that never reads; its queue fills and sends are shed, not a disconnect
    let (r, h) = join_with(&node, key(4), both(), 1024, |v| status(v, NET)).await;
    r.unwrap();
    let _h = h.unwrap();
    let mut busy = 0;
    for i in 0..200 {
        let m = Message::BlockHeaders {
            id: Some(i),
            headers: vec![],
        };
        if matches!(node.send(&peer_id(&key(4)), m), Err(NetError::Busy)) {
            busy += 1;
        }
    }
    assert!(busy > 0);
    let m = node.meter();
    assert_eq!(m.out_queue_full, busy);

    // churn: many peers come and go, the series stay the same
    let series = |m: &xone_net::peers::meter::MeterSnapshot| {
        (m.traffic.len(), m.handshakes.len(), m.disconnects.len())
    };
    let before = series(&m);
    for i in 10..20 {
        let mut p = join(&node, key(i)).await;
        p.conn
            .disconnect(DisconnectReason::TooManyPeers)
            .await
            .unwrap();
    }
    let m = meter_until(&node, |m| {
        m.disconnects
            .contains(&("too_many_peers", "remote", "other", 11))
    })
    .await;
    assert_eq!(series(&m), before);
    assert_eq!(m.handshakes.iter().find(|h| h.0 == "ok").unwrap().1, 13);
}

/// a ban closes the session and refuses the node in and out, also when it is a trusted and
/// static peer; an unban lets it connect again; banning twice is a no-op.
#[tokio::test]
async fn a_banned_node_is_refused_until_unbanned() {
    let (node, _rx) = Peers::new(cfg(), key(1));
    let id = peer_id(&key(2));
    node.add_static(id);
    node.add_trusted(id);
    let mut f = join(&node, key(2)).await;
    assert_eq!(node.ban(id), Ok(true));
    assert_eq!(node.ban(id), Ok(false));
    assert_eq!(f.until_disconnect().await, DisconnectReason::UselessPeer);
    assert_eq!(node.peer_count(), 0);
    let (r, _) = join_with(&node, key(2), both(), 64 * 1024, |v| status(v, NET)).await;
    assert!(matches!(
        r,
        Err(NetError::Rejected(DisconnectReason::UselessPeer))
    ));
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 9));
    assert!(matches!(
        node.dial(addr, id).await,
        Err(NetError::Rejected(DisconnectReason::UselessPeer))
    ));
    assert_eq!(node.banned(), vec![id]);
    // another node is not affected
    let _o = join(&node, key(3)).await;
    assert!(node.unban(&id));
    assert!(!node.unban(&id));
    let _g = join(&node, key(2)).await;
    assert_eq!(node.peer_count(), 2);
}

/// a ban by geth's 32-byte `enode.ID` (keccak of the key) closes the session and refuses the node
/// in and out; banning twice is a no-op, the cap is shared with key bans, and an unban by the same
/// id lets it connect again.
#[tokio::test]
async fn a_node_banned_by_its_enode_id_hash_is_refused_until_unbanned() {
    use alloy_primitives::keccak256;
    let (node, _rx) = Peers::new(cfg(), key(1));
    let id = peer_id(&key(2));
    let h = keccak256(id);
    let mut f = join(&node, key(2)).await;
    assert_eq!(node.ban_hash(h), Ok(true));
    assert_eq!(node.ban_hash(h), Ok(false));
    assert_eq!(f.until_disconnect().await, DisconnectReason::UselessPeer);
    assert!(!node.is_allowed(&id));
    let (r, _) = join_with(&node, key(2), both(), 64 * 1024, |v| status(v, NET)).await;
    assert!(matches!(
        r,
        Err(NetError::Rejected(DisconnectReason::UselessPeer))
    ));
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 9));
    assert!(matches!(
        node.dial(addr, id).await,
        Err(NetError::Rejected(DisconnectReason::UselessPeer))
    ));
    assert_eq!(node.banned_hashes(), vec![h]);
    assert!(node.banned().is_empty());
    let _o = join(&node, key(3)).await;
    assert!(node.unban_hash(&h));
    assert!(!node.unban_hash(&h));
    let _g = join(&node, key(2)).await;
    assert_eq!(node.peer_count(), 2);
    for i in 0..xone_net::peers::MAX_BANS - 1 {
        node.ban_hash(keccak256(i.to_be_bytes())).unwrap();
    }
    node.ban(peer_id(&key(3))).unwrap();
    assert!(node.ban_hash(h).is_err());
    assert!(node.ban(id).is_err());
}

#[tokio::test]
async fn a_local_transactions_packet_reaches_a_connected_peer() {
    use alloy_primitives::Bytes;
    use xone_net::eth::Raw;
    let (node, _rx) = Peers::new(cfg(), key(1));
    let mut f = join(&node, key(2)).await;
    let tx = Raw(Bytes::from(vec![0xc0])); // empty RLP list, a well-formed wire item
    assert_eq!(node.broadcast_transactions(vec![tx]), 1);
    let (code, body) = f.recv().await.expect("transactions packet");
    assert_eq!(code, codes::TRANSACTIONS, "code={code} body={body:?}");
}

fn eth_cfg() -> Config {
    let mut c = cfg();
    c.ethereum_rules = true;
    c.fork_schedule = xone_chainspec::ForkSchedule {
        genesis_time: 0,
        block_forks: vec![10, 20],
        time_forks: vec![],
    };
    c
}

fn status68(version: u64, fork_id: eth::StatusForkId) -> Vec<u8> {
    alloy_rlp::encode(eth::Status68 {
        version: u32::try_from(version).unwrap(),
        network_id: NET,
        td: U256::from(5),
        head: genesis(),
        genesis: genesis(),
        fork_id,
    })
}

/// Ethereum profile: eth/68 Status has six fields, and a peer with an incompatible ForkID is
/// dropped with geth's reason text.
#[tokio::test]
async fn ethereum_profile_filters_fork_id_on_eth68() {
    let (node, _rx) = Peers::new(eth_cfg(), key(1));
    let ours = eth_cfg().fork_schedule.id(genesis(), 0, 0);
    let good = eth::StatusForkId {
        hash: ours.hash,
        next: ours.next,
    };
    let (r, _) = join_with(&node, key(2), vec![Cap::eth(68)], 64 * 1024, |v| {
        status68(v, good)
    })
    .await;
    assert_eq!(r.unwrap(), peer_id(&key(2)));

    let bad = eth::StatusForkId {
        hash: [0xde, 0xad, 0xbe, 0xef],
        next: 0,
    };
    let (r, f) = join_with(&node, key(3), vec![Cap::eth(68)], 64 * 1024, |v| {
        status68(v, bad)
    })
    .await;
    let Err(e @ NetError::Status(eth::status62::StatusError::ForkId(_))) = r else {
        panic!("expected a fork id rejection, got {r:?}");
    };
    assert_eq!(
        e.to_string(),
        "status: fork ID rejected: local incompatible or needs update"
    );
    assert!(
        f.is_err() || f.unwrap().until_disconnect().await == DisconnectReason::SubprotocolError
    );
}

/// XDC profile unchanged: eth/68 still speaks the five-field Status62 and no ForkID is checked.
#[tokio::test]
async fn xdc_profile_keeps_five_field_status_and_no_fork_filter() {
    let mut c = cfg();
    c.fork_schedule = eth_cfg().fork_schedule;
    let (node, _rx) = Peers::new(c, key(1));
    let (r, f) = join_with(&node, key(2), vec![Cap::eth(68)], 64 * 1024, |v| {
        status(v, NET)
    })
    .await;
    assert_eq!(r.unwrap(), peer_id(&key(2)));
    f.unwrap();
}

/// The head moving 32 blocks sends a `BlockRangeUpdate` to eth/69+ peers, with the earliest block served.
#[tokio::test]
async fn block_range_update_is_sent_every_32_blocks() {
    let (node, _rx) = Peers::new(eth_cfg(), key(1));
    let ours = eth_cfg().fork_schedule.id(genesis(), 0, 0);
    let (r, f) = join_with(&node, key(2), vec![Cap::eth(69)], 64 * 1024, |v| {
        alloy_rlp::encode(eth::Status69 {
            version: u32::try_from(v).unwrap(),
            network_id: NET,
            genesis: genesis(),
            fork_id: eth::StatusForkId {
                hash: ours.hash,
                next: ours.next,
            },
            earliest: 0,
            latest: 0,
            latest_hash: genesis(),
        })
    })
    .await;
    r.unwrap();
    let mut f = f.unwrap();
    node.set_earliest(7);
    node.set_head(B256::repeat_byte(9), U256::from(1));
    node.set_head_view(31, 0);
    node.set_head_view(32, 0);
    let (code, body) = f.recv().await.unwrap();
    assert_eq!(code, codes::BLOCK_RANGE_UPDATE);
    let r: eth::BlockRange = eth::exact(&body).unwrap();
    assert_eq!(
        (r.earliest, r.latest, r.latest_hash),
        (7, 32, B256::repeat_byte(9))
    );
}

/// a message the negotiated eth version does not have (eth/72 `GetCells` to an eth/69
/// peer, where 0x14 is past eth's codes) is never sent; the next message still is.
#[tokio::test]
async fn a_code_past_the_negotiated_eth_version_is_not_sent() {
    let (node, _rx) = Peers::new(eth_cfg(), key(1));
    let fork = eth_cfg().fork_schedule.id(genesis(), 0, 0);
    let (r, f) = join_with(&node, key(2), vec![Cap::eth(69)], 64 * 1024, |v| {
        status69_at(v, 0, fork)
    })
    .await;
    r.unwrap();
    let mut f = f.unwrap();
    let to = peer_id(&key(2));
    node.send(
        &to,
        Message::GetCells {
            id: Some(1),
            hashes: vec![B256::repeat_byte(1)],
            mask: Default::default(),
        },
    )
    .unwrap();
    node.send(
        &to,
        Message::GetPooledTransactions {
            id: Some(2),
            hashes: vec![B256::repeat_byte(2)],
        },
    )
    .unwrap();
    let (code, _) = f.recv().await.unwrap();
    assert_eq!(code, codes::GET_POOLED_TXS);
}

fn status69_at(v: u64, latest: u64, fork: xone_chainspec::ForkId) -> Vec<u8> {
    alloy_rlp::encode(eth::Status69 {
        version: u32::try_from(v).unwrap(),
        network_id: NET,
        genesis: genesis(),
        fork_id: eth::StatusForkId {
            hash: fork.hash,
            next: fork.next,
        },
        earliest: 0,
        latest,
        latest_hash: genesis(),
    })
}

/// with slots full, a peer whose latest block stayed more than 128 blocks behind our head
/// for 5 minutes gives its slot to a new peer, the furthest behind first. Before that time, and on
/// an XDC profile, the new peer is refused as before.
#[tokio::test(start_paused = true)]
async fn a_stale_head_peer_is_evicted_for_a_new_one_on_ethereum_chains() {
    for rules in [true, false] {
        let mut c = eth_cfg();
        c.ethereum_rules = rules;
        c.max_peers = 2;
        c.stale_after = Duration::from_secs(5);
        let (node, _rx) = Peers::new(c, key(1));
        let fork = eth_cfg().fork_schedule.id(genesis(), 0, 0);
        let st = |latest| move |v| status69_at(v, latest, fork);
        let caps = || vec![Cap::eth(69)];
        let (r, _a) = join_with(&node, key(2), caps(), 64 * 1024, st(5)).await;
        r.unwrap();
        let (r, _b) = join_with(&node, key(3), caps(), 64 * 1024, st(500)).await;
        r.unwrap();
        node.set_head_view(1_000, 0);
        let (r, _) = join_with(&node, key(4), caps(), 64 * 1024, st(1_000)).await;
        assert!(
            matches!(r, Err(NetError::Rejected(DisconnectReason::TooManyPeers))),
            "{rules} {r:?}"
        );
        tokio::time::advance(Duration::from_secs(6)).await;
        let (r, _c) = join_with(&node, key(4), caps(), 64 * 1024, st(1_000)).await;
        if rules {
            r.unwrap();
            let ids = node.peer_ids();
            assert!(!ids.contains(&peer_id(&key(2))), "furthest behind goes");
            assert!(
                ids.contains(&peer_id(&key(3))) && ids.contains(&peer_id(&key(4))),
                "{ids:?}"
            );
        } else {
            assert!(matches!(
                r,
                Err(NetError::Rejected(DisconnectReason::TooManyPeers))
            ));
        }
    }
}

/// an eth/68 peer has no block number and, after the Merge, a constant TD. On Ethereum
/// chains it ranks 0 (not a saturated TD above every eth/69 peer); XDC keeps the TD.
#[tokio::test]
async fn eth68_rank_is_not_a_td_on_ethereum_chains() {
    let ours = eth_cfg().fork_schedule.id(genesis(), 0, 0);
    let good = eth::StatusForkId {
        hash: ours.hash,
        next: ours.next,
    };
    let (node, mut rx) = Peers::new(eth_cfg(), key(1));
    let (r, _f) = join_with(&node, key(2), vec![Cap::eth(68)], 64 * 1024, |v| {
        status68(v, good)
    })
    .await;
    r.unwrap();
    let Event::Connected { rank, .. } = next_event(&mut rx).await else {
        panic!("connected")
    };
    assert_eq!(rank, 0);
    let (node, mut rx) = Peers::new(cfg(), key(1));
    let _f = join(&node, key(2)).await;
    let Event::Connected { rank, .. } = next_event(&mut rx).await else {
        panic!("connected")
    };
    assert_eq!(rank, 5, "XDC Status62 still ranks by TD");
}

/// with the Ethereum rules on, a discovered node whose ENR `eth` entry EIP-2124 refuses is
/// not dialed; no entry is allowed; XDC filters nothing and puts no `eth` in its ENR.
#[test]
fn enr_eth_entry_filter_and_ours() {
    let (node, _rx) = Peers::new(eth_cfg(), key(1));
    let ours = node.enr_eth().expect("ethereum rules carry eth");
    assert_eq!(ours.hash, eth_cfg().fork_schedule.id(genesis(), 0, 0).hash);
    assert!(node.enr_eth_ok(Some(ours)));
    assert!(node.enr_eth_ok(None));
    let bad = eth::StatusForkId {
        hash: [0xde, 0xad, 0xbe, 0xef],
        next: 0,
    };
    assert!(!node.enr_eth_ok(Some(bad)));
    let (xdc, _rx) = Peers::new(cfg(), key(1));
    assert_eq!(xdc.enr_eth(), None);
    assert!(xdc.enr_eth_ok(Some(bad)));
}

/// positive reputation counts the useful answers of a connected peer; an unknown or gone
/// peer is never credited.
#[tokio::test]
async fn credit_counts_useful_answers_of_a_connected_peer() {
    let (node, _rx) = Peers::new(cfg(), key(1));
    let them = peer_id(&key(2));
    node.credit(&them);
    assert_eq!(node.useful(&them), None, "not connected");
    let _f = join(&node, key(2)).await;
    assert_eq!(node.useful(&them), Some(0));
    node.credit(&them);
    node.credit(&them);
    assert_eq!(node.useful(&them), Some(2));
    node.disconnect(&them, DisconnectReason::TooManyPeers);
    node.credit(&them);
    assert_eq!(node.useful(&them), None);
}

/// geth-audit 2079: our own BFT message is not dropped when the shared outbound queue is full
/// of other traffic, and it is written ahead of what is queued.
#[tokio::test]
async fn own_bft_survives_a_full_outbound_queue() {
    let mut c = cfg();
    c.outbound_queue = 2;
    let (node, _rx) = Peers::new(c, key(1));
    let (r, f) = join_with(&node, key(2), both(), 1024, |v| status(v, NET)).await;
    r.unwrap();
    let mut f = f.unwrap();
    let to = peer_id(&key(2));
    let mut busy = false;
    for i in 0..200 {
        let m = Message::BlockHeaders {
            id: Some(i),
            headers: vec![],
        };
        busy |= matches!(node.send(&to, m), Err(NetError::Busy));
    }
    assert!(busy, "the queue must be full");
    let v = vote(7);
    assert_eq!(node.broadcast_bft(&v), 1, "own vote dropped");
    let want = (codes::VOTE, v.encode_body());
    let mut n = 0;
    loop {
        let got = timeout(T, f.recv())
            .await
            .expect("vote never written")
            .unwrap();
        if got == want {
            break;
        }
        n += 1;
    }
    assert!(n <= 3, "vote written after {n} queued frames");
}

#[tokio::test]
async fn silent_inbound_sockets_do_not_take_dial_handshake_permits() {
    let mut c = cfg();
    c.max_handshakes = 1;
    c.handshake_timeout = Duration::from_millis(300);
    let (node, _rx) = Peers::new(c, key(1));
    let node = std::sync::Arc::new(node);
    // a silent inbound socket holds the one inbound permit
    let (a, _silent) = duplex(1024);
    let n = node.clone();
    let held = tokio::spawn(async move { n.attach(a, None).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (b, _b) = duplex(1024);
    assert!(matches!(
        node.attach(b, None).await,
        Err(NetError::Rejected(DisconnectReason::TooManyPeers))
    ));
    // our own dial still gets a permit: it runs its handshake (and times out on the silent pipe)
    let (d, _d) = duplex(1024);
    assert!(matches!(
        node.attach(d, Some(peer_id(&key(2)))).await,
        Err(NetError::Timeout("handshake"))
    ));
    assert!(held.await.unwrap().is_err());
}

/// `admin_setMaxPeers`: lowering closes the lowest-scored ordinary peers and spares static and
/// trusted ones; raising lets new peers in again.
#[tokio::test]
async fn set_max_peers_lowers_by_score_and_spares_reserved_peers() {
    let mut c = cfg();
    c.max_peers = 6;
    c.dial_ratio = 0;
    let (node, _rx) = Peers::new(c, key(1));
    node.add_static(peer_id(&key(30)));
    node.add_trusted(peer_id(&key(31)));
    let mut keep = Vec::new();
    for i in [30u8, 31, 10, 11, 12, 13] {
        keep.push(join(&node, key(i)).await);
    }
    assert_eq!(node.max_peers(), 6);
    // peer 12 has the best score
    node.credit_inclusion(&std::collections::BTreeMap::from([(peer_id(&key(12)), 5)]));
    assert_eq!(node.set_max_peers(3), 3);
    assert_eq!(node.max_peers(), 3);
    let ids = node.peer_ids();
    assert_eq!(ids.len(), 3);
    for i in [30u8, 31, 12] {
        assert!(ids.contains(&peer_id(&key(i))), "peer {i} was dropped");
    }
    // below the reserved count only ordinary peers go
    assert_eq!(node.set_max_peers(1), 1);
    assert_eq!(node.peer_count(), 2);
    // raised: an ordinary peer joins again
    node.set_max_peers(3);
    let _n = join(&node, key(14)).await;
    assert_eq!(node.peer_count(), 3);
    drop(keep);
}

/// a stale outbound peer does not give its slot to an inbound candidate when the inbound
/// share is full: the dial share stays.
#[tokio::test(start_paused = true)]
async fn a_stale_outbound_peer_is_not_evicted_for_an_inbound_one() {
    let mut c = eth_cfg();
    c.max_peers = 3;
    c.dial_ratio = 3; // at most 2 ordinary inbound
    c.stale_after = Duration::from_secs(5);
    let (node, _rx) = Peers::new(c, key(1));
    let fork = eth_cfg().fork_schedule.id(genesis(), 0, 0);
    let st = |latest| move |v| status69_at(v, latest, fork);
    let caps = || vec![Cap::eth(69)];
    let (r, _a) = join_with(&node, key(2), caps(), 64 * 1024, st(1_000)).await;
    r.unwrap();
    let (r, _b) = join_with(&node, key(3), caps(), 64 * 1024, st(1_000)).await;
    r.unwrap();
    // one outbound peer, far behind
    let (a, b) = duplex(64 * 1024);
    let hello = LocalHello {
        name: "fake".into(),
        caps: caps(),
    };
    let fake = async {
        let mut conn = Conn::accept(b, key(5), &hello).await?;
        let v = conn.eth_version;
        conn.send(codes::STATUS, &st(5)(v)).await?;
        let (code, _) = conn.recv().await?;
        assert_eq!(code, codes::STATUS);
        Ok::<_, NetError>(conn)
    };
    let (r, _out) = tokio::join!(node.attach(a, Some(peer_id(&key(5)))), fake);
    r.unwrap();
    node.set_head_view(1_000, 0);
    tokio::time::advance(Duration::from_secs(6)).await;
    let (r, _c) = join_with(&node, key(4), caps(), 64 * 1024, st(1_000)).await;
    assert!(
        matches!(r, Err(NetError::Rejected(DisconnectReason::TooManyPeers))),
        "{r:?}"
    );
    assert!(node.peer_ids().contains(&peer_id(&key(5))));
}

/// For any peer limit, stale outbound peers (the whole dial share) never give a slot to an inbound
/// candidate while the inbound share is full. Generated limit, async paused-time harness.
#[test]
fn prop_stale_outbound_peers_survive_a_full_inbound_share() {
    use proptest::prelude::*;
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases: 8,
        failure_persistence: None,
        ..ProptestConfig::default()
    });
    runner
        .run(&(3usize..=9), |max_peers| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            rt.block_on(async {
                let out_n = max_peers / 3; // dial share at dial_ratio 3
                let mut c = eth_cfg();
                c.max_peers = max_peers;
                c.dial_ratio = 3;
                c.stale_after = Duration::from_secs(5);
                let (node, _rx) = Peers::new(c, key(1));
                let fork = eth_cfg().fork_schedule.id(genesis(), 0, 0);
                let st = |latest| move |v| status69_at(v, latest, fork);
                let caps = || vec![Cap::eth(69)];
                let mut keep = vec![];
                for i in 10..10 + u8::try_from(max_peers - out_n).unwrap() {
                    let (r, f) = join_with(&node, key(i), caps(), 64 * 1024, st(1_000)).await;
                    r.unwrap();
                    keep.push(f);
                }
                let hello = LocalHello {
                    name: "fake".into(),
                    caps: caps(),
                };
                let mut outs = vec![];
                for i in 50..50 + u8::try_from(out_n).unwrap() {
                    let k = key(i);
                    let (a, b) = duplex(64 * 1024);
                    let fake = async {
                        let mut conn = Conn::accept(b, k, &hello).await?;
                        let v = conn.eth_version;
                        conn.send(codes::STATUS, &st(5)(v)).await?;
                        let (code, _) = conn.recv().await?;
                        assert_eq!(code, codes::STATUS);
                        Ok::<_, NetError>(conn)
                    };
                    let (r, conn) = tokio::join!(node.attach(a, Some(peer_id(&k))), fake);
                    r.unwrap();
                    outs.push((k, conn));
                }
                node.set_head_view(1_000, 0);
                tokio::time::advance(Duration::from_secs(6)).await;
                let (r, _c) = join_with(&node, key(4), caps(), 64 * 1024, st(1_000)).await;
                prop_assert!(
                    matches!(r, Err(NetError::Rejected(DisconnectReason::TooManyPeers))),
                    "{r:?}"
                );
                for (k, _) in &outs {
                    prop_assert!(node.peer_ids().contains(&peer_id(k)));
                }
                Ok(())
            })
        })
        .unwrap();
}

/// an own BFT message that finds the peer's own queue full is not marked as seen by that
/// peer, so a later send of the same message (the vote resent on the round timer) reaches it.
#[tokio::test]
async fn an_own_message_refused_by_a_full_queue_is_sent_again() {
    let (node, _rx) = Peers::new(cfg(), key(1));
    let (r, f) = join_with(&node, key(2), both(), 1024, |v| status(v, NET)).await;
    r.unwrap();
    let mut f = f.unwrap();
    // no await in this loop, so the session drains nothing and the own queue fills
    let mut queued = 0;
    let lost = (1..100u64)
        .map(vote)
        .find(|v| {
            let sent = node.broadcast_bft(v);
            queued += sent;
            sent == 0
        })
        .expect("the own queue never filled");
    let want = (codes::VOTE, lost.encode_body());
    // drain what was queued, then the same message goes out again
    let mut drained = 0;
    while drained < queued {
        let got = timeout(T, f.recv())
            .await
            .expect("queue not drained")
            .unwrap();
        assert_ne!(got, want, "the refused message was written");
        drained += usize::from(got.0 == codes::VOTE);
    }
    assert_eq!(node.broadcast_bft(&lost), 1, "the peer stays marked");
    loop {
        let got = timeout(T, f.recv()).await.expect("never resent").unwrap();
        if got == want {
            break;
        }
    }
}

/// Six nodes, each linked to three others (a prism: two triangles and three rungs, nine links, with
/// cycles). Every node relays what it gets, once per peer and never back to its sender. One vote costs at
/// most two sends per link (one each way), 18 in all, and every node hands it to its application once.
#[tokio::test]
async fn a_vote_in_a_six_node_mesh_is_sent_at_most_twice_per_link_and_handled_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    const LINKS: [(usize, usize); 9] = [
        (0, 1),
        (1, 2),
        (2, 0),
        (3, 4),
        (4, 5),
        (5, 3),
        (0, 3),
        (1, 4),
        (2, 5),
    ];
    let mut nodes = Vec::new();
    let mut rxs = Vec::new();
    for i in 0..6 {
        let (n, rx) = Peers::new(cfg(), key(40 + i));
        nodes.push(n);
        rxs.push(rx);
    }
    for (a, b) in LINKS {
        let (x, y) = duplex(64 * 1024);
        let (r1, r2) = tokio::join!(
            nodes[a].attach(x, None),
            nodes[b].attach(y, Some(nodes[a].id()))
        );
        r1.unwrap();
        r2.unwrap();
    }
    for n in &nodes {
        assert_eq!(n.peer_count(), 3);
    }
    let sends = Arc::new(AtomicUsize::new(0));
    let handled: Vec<Arc<AtomicUsize>> = (0..6).map(|_| Arc::new(AtomicUsize::new(0))).collect();
    for (i, mut rx) in rxs.into_iter().enumerate() {
        let (node, sends, handled) = (nodes[i].clone(), sends.clone(), handled[i].clone());
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                if let Event::Message {
                    peer,
                    msg: Message::Bft(m),
                    ..
                } = ev
                {
                    // the application verified it: relay
                    handled.fetch_add(1, Ordering::SeqCst);
                    sends.fetch_add(node.relay_bft(&m, &peer), Ordering::SeqCst);
                }
            }
        });
    }
    let v = vote(77);
    sends.fetch_add(nodes[0].broadcast_bft(&v), Ordering::SeqCst);
    let t = Instant::now();
    while (1..6).any(|i| handled[i].load(Ordering::SeqCst) == 0) {
        assert!(t.elapsed() < T, "the vote did not reach every node");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // let any copy still on a link arrive
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        handled[0].load(Ordering::SeqCst),
        0,
        "never back to its origin"
    );
    for (i, h) in handled.iter().enumerate().skip(1) {
        assert_eq!(h.load(Ordering::SeqCst), 1, "node {i} handled it once");
    }
    let n = sends.load(Ordering::SeqCst);
    assert!(n <= 2 * LINKS.len(), "{n} sends for one vote");
}
