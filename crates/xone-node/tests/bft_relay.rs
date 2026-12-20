#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! A node that does not mine relays the XDPoS V2 votes, timeouts and SyncInfos it verified.
//!
//! Topology: masternodes V1..V4 -- R -- M. R is a real node on a V2 chain that starts at genesis; V1..V4,
//! M and an outsider X are fake peers over in-memory pipes that hold the keys of the chain's masternodes
//! (X holds none). M's only link to the others is R. R is, in turn, a node without a producer (no key on a
//! chain that runs no standby producer), a standby producer (no key, V2 chain), and a paused signer.
//! No sockets, no network.
//!
//! Validators A and B, each linked only to a follower F (a standby producer), exchange their votes
//! through F, and A forms a QC of B's side's votes plus its own.

mod common;

use std::{
    io::{BufRead, BufReader, Write},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use alloy_primitives::{Address, B256, U256};
use common::scratch;
use secp256k1::SecretKey;
use serde_json::{json, Value};
use tokio::{
    io::{duplex, DuplexStream},
    runtime::Runtime,
    time::timeout,
};
use xone_consensus::v2::cert::{timeout_digest, vote_digest};
use xone_net::{
    eth::{codes, BftMessage, Status62},
    rlpx::{Cap, Conn, DisconnectReason, LocalHello},
    NetError,
};
use xone_node::{datadir, services, Config};
use xone_primitives::{
    BlockInfo, Domain, QuorumCert, Signer, SyncInfo, Timeout, TimeoutCert, Vote,
};
use xone_signer::LocalSigner;

const STAMP: &str = "xone/v0.0.0-test/linux-x86_64/rustc1";
const CHAIN: u64 = 4583;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The masternode keys: V1..V4 are 0..4, M is 4.
fn masternode(i: usize) -> LocalSigner {
    LocalSigner::from_dev_seed(&format!("bft-relay-masternode-{i}")).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Relay {
    /// No key, and the chain runs no standby producer (XDC mainnet's rule): no producer at all.
    NoProducer,
    /// No key on a V2 chain: a standby producer.
    Standby,
    /// A masternode key whose production the operator paused (`miner_stop`).
    Paused,
}

struct Node {
    built: services::Built,
    dir: PathBuf,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.built.node.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn ipc_rpc(sock: &Path, method: &str, params: Value) -> Value {
    let mut s = UnixStream::connect(sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let req = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    s.write_all(format!("{req}\n").as_bytes()).unwrap();
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).unwrap();
    serde_json::from_str(line.trim()).unwrap()
}

/// R on a fresh V2 chain whose masternodes are the five test keys (and R's own key when it holds one).
fn start(kind: Relay, tag: &str) -> Node {
    let dir = scratch(&format!("bft-relay-{tag}"));
    std::fs::create_dir_all(&dir).unwrap();
    let mut masternodes: Vec<Address> = (0..5).map(|i| masternode(i).address()).collect();
    let mut cfg = Config {
        datadir: dir.join("node"),
        ..Config::default()
    };
    if let Relay::Paused = kind {
        let pw = dir.join("password");
        std::fs::write(&pw, "pw\n").unwrap();
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
        let acct = xone_node::keystore::create(
            &dir.join("keys"),
            &xone_node::keystore::PasswordSource::File(pw.clone()),
            true,
        )
        .unwrap();
        masternodes.push(acct.address);
        cfg.mining.mine = true;
        cfg.mining.keystore = Some(acct.path);
        cfg.mining.password_file = Some(pw);
    }
    let (genesis, table) =
        xone_node::dev::chain_with_v2(&masternodes, 2, CHAIN, xone_node::dev::Upgrades::Devnet)
            .unwrap();
    let (g, t) = (dir.join("genesis.json"), dir.join("chainspec.json"));
    std::fs::write(&g, genesis).unwrap();
    std::fs::write(&t, table).unwrap();
    cfg.override_genesis = Some(g);
    cfg.chainspec = Some(t);
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    cfg.ipc.disabled = !matches!(kind, Relay::Paused);
    let l = &mut cfg.limits;
    (l.disk_exit_pct, l.disk_stop_pct, l.disk_resume_pct) = (0, 0, 0);
    (
        l.disk_exit_min_bytes,
        l.disk_stop_min_bytes,
        l.disk_resume_min_bytes,
    ) = (1, 2, 3);
    let (marker, mut spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    if let Relay::NoProducer = kind {
        // the one V2 chain without a standby producer is XDC mainnet; a private chainspec may not
        // claim its id, so the test sets it on the loaded spec
        spec.chain_id = 50;
    }
    let mut built = services::build(&cfg, &marker, spec, &genesis, STAMP).unwrap();
    built.node.start().unwrap();
    if let Relay::Paused = kind {
        let ipc = cfg.datadir.join("xone.ipc");
        let t = Instant::now();
        while !ipc.exists() {
            assert!(t.elapsed() < Duration::from_secs(10), "no IPC socket");
            std::thread::sleep(ms(20));
        }
        assert_eq!(
            ipc_rpc(&ipc, "miner_stop", json!([]))["result"],
            json!(true)
        );
        assert_eq!(
            ipc_rpc(&ipc, "eth_mining", json!([]))["result"],
            json!(false)
        );
    }
    Node { built, dir }
}

/// A fake peer: a raw session that sees every frame R sends.
struct Fake {
    conn: Conn<DuplexStream>,
}

impl Fake {
    async fn join(r: &Node, key: SecretKey) -> Self {
        let peers = r.built.net.peers.clone();
        let (net, genesis) = (peers.config().network_id, r.built.core.genesis);
        let (a, b) = duplex(1 << 20);
        let hello = LocalHello {
            name: "fake".into(),
            caps: vec![Cap::eth(101), Cap::eth(100)],
        };
        let fake = async {
            let mut conn = Conn::connect(b, key, peers.id(), &hello).await.unwrap();
            let status = Status62 {
                version: u32::try_from(conn.eth_version).unwrap(),
                network_id: net,
                td: U256::ZERO,
                head: genesis,
                genesis,
            };
            conn.send(codes::STATUS, &alloy_rlp::encode(status))
                .await
                .unwrap();
            let (code, _) = conn.recv().await.unwrap();
            assert_eq!(code, codes::STATUS);
            conn
        };
        let (ours, conn) = tokio::join!(peers.attach(a, None), fake);
        ours.unwrap();
        Self { conn }
    }

    async fn send(&mut self, m: &BftMessage) {
        self.conn.send(m.code(), &m.encode_body()).await.unwrap();
    }

    async fn send_raw(&mut self, code: u64, body: &[u8]) {
        self.conn.send(code, body).await.unwrap();
    }

    /// The next BFT message R sends within `d`, as `(code, body)`; other traffic is skipped.
    async fn recv_within(&mut self, d: Duration) -> Option<(u64, Vec<u8>)> {
        let until = tokio::time::Instant::now() + d;
        loop {
            match tokio::time::timeout_at(until, self.conn.recv()).await {
                Err(_) => return None,
                Ok(Ok((code, body))) if codes::is_bft(code) => return Some((code, body)),
                Ok(Ok(_)) => {}
                Ok(Err(e)) => panic!("session ended: {e}"),
            }
        }
    }

    /// Reads until R ends the session; the reason it gave.
    async fn until_disconnect(&mut self, d: Duration) -> DisconnectReason {
        timeout(d, async {
            loop {
                match self.conn.recv().await {
                    Err(NetError::Disconnect(r)) => return r,
                    Err(e) => panic!("expected a Disconnect, got {e}"),
                    Ok(_) => {}
                }
            }
        })
        .await
        .expect("R kept the session of a peer that sent invalid messages")
    }
}

fn wire(m: &BftMessage) -> (u64, Vec<u8>) {
    (m.code(), m.encode_body())
}

fn vote(s: &LocalSigner, info: &BlockInfo) -> BftMessage {
    let sig = s.sign(Domain::VoteV2, &vote_digest(info, 0)).unwrap().bytes;
    BftMessage::Vote(Vote {
        proposed_block_info: info.clone(),
        signature: sig,
        gap_number: 0,
    })
}

fn timeout_msg(s: &LocalSigner, round: u64) -> Timeout {
    Timeout {
        round,
        signature: s
            .sign(Domain::TimeoutV2, &timeout_digest(round, 0))
            .unwrap()
            .bytes,
        gap_number: 0,
    }
}

/// A block of `round` that nobody holds: a vote needs only its signer and round to be judged.
fn block(round: u64) -> BlockInfo {
    BlockInfo {
        hash: B256::repeat_byte(u8::try_from(round).unwrap()),
        round,
        number: round,
    }
}

async fn relay_scenario(kind: Relay) {
    let r = start(kind, &format!("{kind:?}"));
    let mut v = Vec::new();
    for i in 0..4u8 {
        v.push(Fake::join(&r, SecretKey::from_secret_bytes([0x10 + i; 32]).unwrap()).await);
    }
    let mut m = Fake::join(&r, SecretKey::from_secret_bytes([0x20; 32]).unwrap()).await;
    let mut x = Fake::join(&r, SecretKey::from_secret_bytes([0x30; 32]).unwrap()).await;
    assert_eq!(r.built.net.peers.peer_count(), 6);
    let keys: Vec<LocalSigner> = (0..4).map(masternode).collect();

    // 1. a vote of V1 reaches M unchanged within 500 ms, and never goes back to V1
    let v1 = vote(&keys[0], &block(1));
    let t = Instant::now();
    v[0].send(&v1).await;
    assert_eq!(
        m.recv_within(ms(500)).await,
        Some(wire(&v1)),
        "{kind:?}: the vote of V1 did not reach M"
    );
    assert!(t.elapsed() < ms(500));
    assert!(
        v[0].recv_within(ms(200)).await.is_none(),
        "{kind:?}: echoed to its sender"
    );

    // 2. the same bytes from V2 and V3 are duplicates: M gets nothing more
    v[1].send(&v1).await;
    v[2].send(&v1).await;
    assert!(
        m.recv_within(ms(300)).await.is_none(),
        "{kind:?}: sent twice"
    );

    // 3. a timeout and a SyncInfo are relayed the same way
    let to = BftMessage::Timeout(timeout_msg(&keys[1], 1));
    v[1].send(&to).await;
    assert_eq!(m.recv_within(ms(500)).await, Some(wire(&to)), "{kind:?}");
    let genesis = BlockInfo {
        hash: r.built.core.genesis,
        round: 0,
        number: 0,
    };
    // certificates of all five test keys: past the threshold of five masternodes and of six (the paused
    // signer's own key is the sixth)
    let all: Vec<LocalSigner> = (0..5).map(masternode).collect();
    let si = BftMessage::SyncInfo(SyncInfo {
        highest_quorum_cert: QuorumCert {
            proposed_block_info: genesis.clone(),
            signatures: all
                .iter()
                .map(|k| {
                    k.sign(Domain::VoteV2, &vote_digest(&genesis, 0))
                        .unwrap()
                        .bytes
                })
                .collect(),
            gap_number: 0,
        },
        highest_timeout_cert: TimeoutCert {
            round: 1,
            signatures: all.iter().map(|k| timeout_msg(k, 1).signature).collect(),
            gap_number: 0,
        },
    });
    v[2].send(&si).await;
    assert_eq!(m.recv_within(ms(500)).await, Some(wire(&si)), "{kind:?}");

    // 4. a vote of a key that is no masternode, one with a bad signature and a malformed body are relayed to
    // nobody; the sender is scored until R ends its session
    let outsider = LocalSigner::from_dev_seed("bft-relay-outsider").unwrap();
    x.send(&vote(&outsider, &block(2))).await;
    let BftMessage::Vote(mut forged) = vote(&keys[3], &block(2)) else {
        unreachable!()
    };
    forged.signature = vec![0x55; 65].into();
    x.send(&BftMessage::Vote(forged)).await;
    x.send_raw(codes::VOTE, &[0xc0]).await;
    assert!(
        m.recv_within(ms(500)).await.is_none(),
        "{kind:?}: an invalid message was relayed"
    );
    for i in 0..30u8 {
        let mut b = block(2);
        b.hash = B256::repeat_byte(0x80 | i);
        let m = vote(&outsider, &b);
        // R may end the session before the last of them
        if x.conn.send(m.code(), &m.encode_body()).await.is_err() {
            break;
        }
    }
    assert_eq!(
        x.until_disconnect(Duration::from_secs(10)).await,
        DisconnectReason::SubprotocolError
    );
    assert!(m.recv_within(ms(200)).await.is_none(), "{kind:?}");

    // 5. the votes of V1..V4 for one block all reach M within 500 ms
    let info = block(2);
    let t = Instant::now();
    for (p, k) in v.iter_mut().zip(&keys) {
        p.send(&vote(k, &info)).await;
    }
    let mut got = 0;
    while got < 4 {
        let left = ms(500).saturating_sub(t.elapsed());
        match m.recv_within(left).await {
            Some((codes::VOTE, _)) => got += 1,
            Some(other) => panic!("{kind:?}: unexpected {other:?}"),
            None => break,
        }
    }
    assert_eq!(
        got, 4,
        "{kind:?}: votes of the quorum reached M within 500 ms"
    );
}

#[test]
fn a_node_without_a_producer_relays_votes_timeouts_and_sync_info() {
    Runtime::new()
        .unwrap()
        .block_on(relay_scenario(Relay::NoProducer));
}

#[test]
fn a_standby_node_relays_votes_timeouts_and_sync_info() {
    Runtime::new()
        .unwrap()
        .block_on(relay_scenario(Relay::Standby));
}

#[test]
fn a_paused_signer_relays_votes_timeouts_and_sync_info() {
    Runtime::new()
        .unwrap()
        .block_on(relay_scenario(Relay::Paused));
}

/// A and B have no link but F. B's side (masternodes 1..3) votes; the votes reach A through F, each
/// once, and with A's own vote they make a QC that passes the chain's threshold. A's vote reaches B the
/// same way. A copy B sends again is not forwarded.
#[test]
fn validators_behind_one_follower_exchange_votes_and_form_a_qc() {
    Runtime::new().unwrap().block_on(async {
        let f = start(Relay::Standby, "qc");
        let mut a = Fake::join(&f, SecretKey::from_secret_bytes([0x41; 32]).unwrap()).await;
        let mut b = Fake::join(&f, SecretKey::from_secret_bytes([0x42; 32]).unwrap()).await;
        let keys: Vec<LocalSigner> = (0..4).map(masternode).collect();
        let info = block(1);

        let mut sigs = Vec::new();
        for k in &keys[1..] {
            let v = vote(k, &info);
            b.send(&v).await;
            let got = a.recv_within(ms(1000)).await;
            assert_eq!(got, Some(wire(&v)), "B's vote did not reach A through F");
            let BftMessage::Vote(v) = v else {
                unreachable!()
            };
            sigs.push(v.signature);
        }
        // A's own vote goes the other way
        let own = vote(&keys[0], &info);
        a.send(&own).await;
        assert_eq!(
            b.recv_within(ms(1000)).await,
            Some(wire(&own)),
            "A's vote did not reach B"
        );
        let BftMessage::Vote(own) = own else {
            unreachable!()
        };
        sigs.push(own.signature);

        // a duplicate is not forwarded twice, nor sent back to its sender
        b.send(&vote(&keys[1], &info)).await;
        assert!(
            a.recv_within(ms(300)).await.is_none(),
            "a duplicate was forwarded"
        );
        assert!(
            b.recv_within(ms(200)).await.is_none(),
            "echoed to its sender"
        );

        let masternodes: Vec<Address> = (0..5).map(|i| masternode(i).address()).collect();
        let threshold = f
            .built
            .core
            .spec
            .xdpos
            .v2
            .as_ref()
            .unwrap()
            .config_at_round(1)
            .unwrap()
            .cert_threshold;
        let qc = QuorumCert {
            proposed_block_info: info,
            signatures: sigs,
            gap_number: 0,
        };
        xone_consensus::v2::cert::verify_qc(&qc, &masternodes, threshold)
            .expect("A forms a QC from the votes F relayed and its own");
        // three votes are not enough: the relayed ones are needed
        let mut short = qc.clone();
        short.signatures.truncate(3);
        assert!(xone_consensus::v2::cert::verify_qc(&short, &masternodes, threshold).is_err());
    });
}

/// Eight peers flood R with timeouts it cannot judge (their gap block is not imported, within two epochs of
/// its head, so the far-ahead drop keeps them), each sending its own 32 again and again, while V1..V4 vote.
/// The votes reach M within one round (2 s), no junk reaches M, and every flooding peer loses its session for
/// replaying what R could not judge; V1..V4 and M keep theirs.
#[test]
fn eight_flooding_peers_do_not_hold_up_honest_votes_and_lose_their_sessions() {
    Runtime::new().unwrap().block_on(async {
        let r = start(Relay::NoProducer, "flood");
        let keys: Vec<LocalSigner> = (0..4).map(masternode).collect();
        let mut v = Vec::new();
        for i in 0..4u8 {
            v.push(Fake::join(&r, SecretKey::from_secret_bytes([0x50 + i; 32]).unwrap()).await);
        }
        let mut m = Fake::join(&r, SecretKey::from_secret_bytes([0x60; 32]).unwrap()).await;
        let mut junk = Vec::new();
        for i in 0..8u8 {
            junk.push(Fake::join(&r, SecretKey::from_secret_bytes([0x70 + i; 32]).unwrap()).await);
        }
        let peers = r.built.net.peers.clone();
        assert_eq!(peers.peer_count(), 13);
        let per_peer = 32u64;
        let flood: Vec<Vec<(u64, Vec<u8>)>> = (0..8u64)
            .map(|j| {
                (0..per_peer)
                    .map(|i| {
                        let gap = 450 + j * per_peer + i;
                        let sig = keys[0]
                            .sign(Domain::TimeoutV2, &timeout_digest(1, gap))
                            .unwrap()
                            .bytes;
                        wire(&BftMessage::Timeout(Timeout {
                            round: 1,
                            signature: sig,
                            gap_number: gap,
                        }))
                    })
                    .collect()
            })
            .collect();
        let info = block(1);
        let flooding = async {
            let mut alive = [true; 8];
            let mut honest_at = None;
            for pass in 0..40 {
                for (j, p) in junk.iter_mut().enumerate() {
                    if !alive[j] {
                        continue;
                    }
                    for (code, body) in &flood[j] {
                        if p.conn.send(*code, body).await.is_err() {
                            alive[j] = false;
                            break;
                        }
                    }
                }
                if pass == 2 {
                    honest_at = Some(Instant::now());
                    for (p, k) in v.iter_mut().zip(&keys) {
                        p.send(&vote(k, &info)).await;
                    }
                }
                tokio::time::sleep(ms(100)).await;
                if peers.peer_count() == 5 {
                    break;
                }
            }
            honest_at.expect("the honest votes were sent")
        };
        let reading = async {
            let mut at = Vec::new();
            let until = Instant::now() + Duration::from_secs(8);
            while at.len() < 4 {
                match m
                    .recv_within(until.saturating_duration_since(Instant::now()))
                    .await
                {
                    Some((codes::VOTE, _)) => at.push(Instant::now()),
                    Some((code, _)) => panic!("a message of code {code} reached M"),
                    None => break,
                }
            }
            at
        };
        let (honest_at, arrivals) = tokio::join!(flooding, reading);
        assert_eq!(arrivals.len(), 4, "the votes of V1..V4 reached M");
        for a in &arrivals {
            assert!(
                a.saturating_duration_since(honest_at) < Duration::from_secs(2),
                "a vote took {:?}",
                a.saturating_duration_since(honest_at)
            );
        }
        let t = Instant::now();
        while peers.peer_count() > 5 {
            assert!(
                t.elapsed() < Duration::from_secs(10),
                "{} flooding peer(s) kept their sessions",
                peers.peer_count() - 5
            );
            tokio::time::sleep(ms(50)).await;
        }
        assert_eq!(peers.peer_count(), 5, "V1..V4 and M keep their sessions");
        assert!(m.recv_within(ms(300)).await.is_none(), "junk reached M");
    });
}
