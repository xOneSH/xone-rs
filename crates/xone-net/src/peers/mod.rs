//! Peer sessions: bounded dial and handshake, admission, per-peer queues with the bounds of
//! ADR-007 section 2, scoring, BFT gossip and a `shutdown` with a time bound.
//!
//! One task per peer reads frames and forwards messages to the application through a bounded
//! channel of [`Event`]s. A session never stops reading the socket to wait for the application:
//! a full per-peer queue drops, rejects or disconnects according to its policy (ADR-007
//! section 2: no backpressure on a peer socket).
//!
//! Trust ([`trusted`]) changes who gets a slot and who is banned. It does not change what is
//! validated: every message of every peer is decoded strictly, checked against its size cap and
//! counted against the same queue bounds, and an undecodable data-plane message ends the
//! session of a trusted peer as it ends any other.

pub mod dropper;
pub mod manual_ban;
pub mod meter;
pub mod score;
mod stale;
pub mod trusted;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use alloy_primitives::{keccak256, B256, U256};
use alloy_rlp::Decodable;
use futures::future::join_all;
use secp256k1::SecretKey;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, timeout, Instant};
use xone_primitives::limits::{BoundedQueue, Offence, Overflow, Push};
use xone_primitives::Header;

use crate::bft_gossip::{Gossip, Receive};
use crate::eth::status62::{Local, StatusError};
use crate::eth::{self, codes, BftMessage, Framing, Message, Status62};
use crate::rlpx::{peer_id, Cap, Conn, DisconnectReason, LocalHello, PeerId, Sub};
use crate::NetError;
use score::{Scoreboard, Verdict};
use stale::behind_since;
pub use trusted::MAX_INBOUND_PER_PREFIX;
use trusted::{admit, max_inbound, outbound_group_full, prefix_full, Admission, Connected, Trust};

pub use xone_primitives::limits::PeerLimits;

/// Timeouts and limits. Every value is a bound: there is no "wait forever" setting.
#[derive(Debug, Clone)]
pub struct Config {
    pub name: String,
    pub network_id: u64,
    pub genesis: B256,
    /// Head and TD we put in our Status (TD only ranks us on the other side).
    pub head: B256,
    pub td: U256,
    /// eth versions we offer, best first. Default: 101, 100, then public 72–66.
    /// `[100]` is for talking to (or testing against) a legacy-only peer.
    pub versions: Vec<u64>,
    /// Capabilities offered next to eth. Default: all of [`Sub::ALL`] (every node serves snap/1
    /// and xpre/1 from its retained state window).
    pub subs: Vec<Sub>,
    /// ADR-007 section 8: 50.
    pub max_peers: usize,
    /// Slots kept for peers we dial: ordinary inbound peers take at most
    /// `max_peers - max_peers / dial_ratio` (geth `DialRatio`, 3); 0 keeps none.
    pub dial_ratio: usize,
    /// Ordinary inbound sessions one public prefix (IPv4 /24, IPv6 /48) may hold; 0 is no cap
    /// (`--p2p.inbound-per-prefix`).
    pub max_inbound_per_prefix: usize,
    /// `--p2p.outbound-per-group`: ordinary outbound sessions one group (ASN with
    /// [`Self::asmap`], else IPv4 /24 or IPv6 /48) may hold; 0 is no cap. Static and trusted
    /// peers are exempt.
    pub max_outbound_per_group: usize,
    /// TCP connect. xOneGo `b437ca9a`: 1 to 5 s so a dial cannot hold up shutdown.
    pub dial_timeout: Duration,
    /// ECIES, Hello and Status together (geth `p2p/transport.go:39`, `handshake.go:77`: 5 s).
    pub handshake_timeout: Duration,
    /// Time allowed for one Disconnect frame.
    pub disconnect_timeout: Duration,
    /// Time allowed for one message write; a peer that stops reading is dropped
    /// (geth `p2p/server.go:57` read timeout is 30 s, write 20 s).
    pub write_timeout: Duration,
    /// Silence after which a peer is dropped. A live peer pings every 15 s (`p2p/peer.go:48`).
    pub idle_timeout: Duration,
    /// Quiet time after which this side sends a Ping (geth `pingInterval`: 15 s).
    pub ping_interval: Duration,
    /// Time a Ping may wait for its Pong before the peer is dropped.
    pub pong_timeout: Duration,
    /// Time [`Peers::shutdown`] waits for sessions before aborting them.
    pub shutdown_grace: Duration,
    /// Handshakes in progress at once, inbound and our own dials each; more are refused
    /// (unauthenticated sockets are cheap). Two pools, as geth `MaxPendingPeers` and
    /// `maxActiveDials`: silent inbound sockets cannot block our dials to static peers.
    pub max_handshakes: usize,
    /// Messages queued for one peer to send.
    pub outbound_queue: usize,
    /// ADR-007 Q2: events waiting for the application.
    pub event_queue: usize,
    /// `--eth.requiredblocks`: a peer that serves another hash at one of these heights is dropped
    /// (geth `eth/handler.go`). A peer that does not have the height yet is kept.
    pub required_blocks: Vec<(u64, B256)>,
    /// Time one required-block header may take (geth: 15 s).
    pub required_timeout: Duration,
    pub limits: PeerLimits,
    /// `--netrestrict`: connections to and from other networks are refused.
    pub restrict: Option<crate::netrestrict::NetRestrict>,
    /// `--p2p.asmap`: with a map, the inbound cap per prefix counts per ASN.
    pub asmap: Option<std::sync::Arc<crate::asmap::AsMap>>,
    /// `--p2p.proxy`: outbound dials go through this SOCKS5 proxy.
    pub proxy: Option<SocketAddr>,
    /// `--p2p.onlynet`: the address families this node dials.
    pub onlynet: crate::socks5::OnlyNet,
    /// Public Ethereum fork schedule for eth/69–72 Status ForkID. Empty on XDC-only nodes.
    pub fork_schedule: xone_chainspec::ForkSchedule,
    /// Genesis timestamp, used with `fork_schedule` when the head is still genesis.
    pub genesis_time: u64,
    /// Ethereum profile: eth/66-68 Status carries the ForkID, every Status is checked against
    /// EIP-2124, and `BlockRangeUpdate` is sent. Off on XDC networks (five-field Status62, no filter).
    pub ethereum_rules: bool,
    /// Official XDC-Subnet header layout on the wire. Off on chain 50/51.
    pub subnet: bool,
    /// Time a peer must trail our head by more than 128 blocks before a full node evicts it for a
    /// new peer (Ethereum rules only).
    pub stale_after: Duration,
    /// Answer discv4 pings with a standard type-1 PING when bonding (Hive discv4).
    /// Default false: XDC nodes send type 5 (`UseXDCPing`).
    pub standard_ping: bool,
    /// Also advertise snap/2 (EIP-8189) for public Ethereum testers. Off by
    /// default so two xOne nodes keep snap/1 and GetTrieNodes healing.
    pub offer_snap2: bool,
}

impl Config {
    pub fn new(name: &str, network_id: u64, genesis: B256) -> Self {
        Self {
            name: name.to_owned(),
            network_id,
            genesis,
            head: genesis,
            td: U256::ZERO,
            versions: eth::default_versions(),
            subs: Sub::ALL.to_vec(),
            max_peers: 50,
            dial_ratio: 3,
            max_inbound_per_prefix: MAX_INBOUND_PER_PREFIX,
            max_outbound_per_group: 0,
            dial_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(5),
            disconnect_timeout: Duration::from_secs(1),
            write_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(30),
            ping_interval: Duration::from_secs(15),
            pong_timeout: Duration::from_secs(10),
            shutdown_grace: Duration::from_secs(2),
            max_handshakes: 64,
            outbound_queue: 64,
            event_queue: 4096,
            required_blocks: Vec::new(),
            required_timeout: Duration::from_secs(15),
            limits: PeerLimits::default(),
            restrict: None,
            asmap: None,
            proxy: None,
            onlynet: crate::socks5::OnlyNet::Any,
            fork_schedule: xone_chainspec::ForkSchedule::default(),
            genesis_time: 0,
            ethereum_rules: false,
            subnet: false,
            stale_after: stale::AFTER,
            standard_ping: false,
            offer_snap2: false,
        }
    }
}

/// What the application sees.
#[derive(Debug, Clone)]
pub enum Event {
    Connected {
        peer: PeerId,
        version: u64,
        /// The peer's TD, saturated. Ranking only.
        rank: u64,
        /// The head hash of the peer's Status.
        head: B256,
        inbound: bool,
        /// The capabilities next to eth that both sides offer.
        subs: Vec<Sub>,
    },
    /// Any message except Status. A BFT message arrives once, after dedup; call
    /// [`Peers::relay_bft`] after verifying it.
    Message {
        peer: PeerId,
        msg: Message,
    },
    Disconnected {
        peer: PeerId,
    },
}

#[derive(Debug)]
enum Cmd {
    Send(Message),
    Close(DisconnectReason),
}

/// Result of [`Peers::shutdown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Sessions that ended within the grace time.
    pub closed: usize,
    /// Sessions that did not and were aborted.
    pub aborted: usize,
}

struct Entry {
    seq: u64,
    /// The peer dialled us: it holds an inbound slot.
    inbound: bool,
    /// The client name and capabilities from the peer's Hello, and its socket address when known.
    name: String,
    caps: Vec<String>,
    eth_version: u64,
    addr: Option<SocketAddr>,
    /// Latest block the peer advertised (Status or `BlockRangeUpdate`, eth/69+ on Ethereum chains);
    /// 0 when unknown.
    latest: u64,
    behind_since: Option<Instant>,
    /// Requests this peer answered with data (positive reputation).
    useful: u64,
    /// When the session started, and its inclusion score ([`dropper`]).
    started: Instant,
    inclusion: f64,
    tx: mpsc::Sender<Cmd>,
    /// Our own BFT messages: the session drains this before `tx`, so queued relays and
    /// transactions cannot make it drop our own vote, timeout or sync info.
    own: mpsc::Sender<Cmd>,
    task: JoinHandle<()>,
}

/// One connected peer as `admin_peers` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSnapshot {
    pub id: PeerId,
    /// The client name from the peer's Hello.
    pub name: String,
    /// The capabilities from the peer's Hello, as `name/version`.
    pub caps: Vec<String>,
    /// The negotiated eth protocol version.
    pub eth_version: u64,
    /// The negotiated snap protocol version, 0 when the peer did not offer snap.
    pub snap_version: u64,
    /// The remote socket address, when the connection came from a TCP socket.
    pub remote: Option<SocketAddr>,
    pub inbound: bool,
    pub trusted: bool,
    /// True when this peer is in the static set (dialled and redialled).
    pub r#static: bool,
    /// the ASN of the remote address, when `--p2p.asmap` covers it.
    pub asn: Option<u32>,
}

struct State {
    closed: bool,
    next_seq: u64,
    head: (B256, U256),
    /// Head block number and timestamp for eth/69 Status and ForkID.
    head_number: u64,
    head_time: u64,
    /// Lowest block served (bodies and receipts), sent as `earliest` in eth/69 Status and range updates.
    earliest: u64,
    /// Head number of the last `BlockRangeUpdate` fan-out.
    range_sent: u64,
    peers: BTreeMap<PeerId, Entry>,
    gossip: Gossip,
    score: Scoreboard,
    trust: Trust,
    /// Node permissioning: when set, only these node ids connect, in or out.
    allow: Option<std::collections::HashSet<PeerId>>,
    /// Operator bans (`admin_banPeer`): these node ids never connect, in or out, whatever
    /// their address or a static or trusted mark. Kept apart from the automatic score, which a ban
    /// or an unban does not touch. In memory: a restart starts with none. At most [`MAX_BANS`].
    banned: std::collections::BTreeSet<PeerId>,
    /// When true, only static and trusted peers may start or keep a session.
    deny_unreserved: bool,
}

/// The most node ids an operator can ban at once.
pub const MAX_BANS: usize = 4096;

#[derive(Clone)]
pub struct Peers {
    key: SecretKey,
    id: PeerId,
    cfg: Arc<Config>,
    hello: Arc<LocalHello>,
    state: Arc<Mutex<State>>,
    events: mpsc::Sender<Event>,
    /// Extra listeners (history backfill). `try_send` only, so a slow
    /// watcher cannot stall the live follower.
    watchers: Arc<Mutex<Vec<mpsc::Sender<Event>>>>,
    handshakes: Arc<Semaphore>,
    dial_handshakes: Arc<Semaphore>,
    start: Instant,
    /// Peers dropped by the required-block check; `xone_peers_required_block_refused_total`.
    refused: Arc<AtomicU64>,
    /// Traffic, handshake, disconnect and queue counters.
    meter: Arc<meter::Meter>,
    disc: Arc<crate::disc_meter::DiscMeter>,
}

fn lock(m: &Mutex<State>) -> MutexGuard<'_, State> {
    // A panic in one session must not take the whole peer set with it.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Blocks the head moves between two `BlockRangeUpdate` messages.
const RANGE_STEP: u64 = 32;

fn framing(version: u64) -> Framing {
    eth::framing(version)
}

async fn bye<Io: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut Conn<Io>,
    reason: DisconnectReason,
    within: Duration,
) {
    // best effort: the peer may be gone or not reading
    let _ = timeout(within, conn.disconnect(reason)).await;
}

impl Peers {
    pub fn new(cfg: Config, key: SecretKey) -> (Self, mpsc::Receiver<Event>) {
        let (events, rx) = mpsc::channel(cfg.event_queue.max(1));
        let state = State {
            closed: false,
            next_seq: 0,
            head: (cfg.head, cfg.td),
            head_number: 0,
            head_time: cfg.genesis_time,
            earliest: 0,
            range_sent: 0,
            peers: BTreeMap::new(),
            gossip: Gossip::default(),
            score: Scoreboard::new(cfg.limits),
            trust: Trust::default(),
            allow: None,
            banned: std::collections::BTreeSet::new(),
            deny_unreserved: false,
        };
        let hello = LocalHello {
            name: cfg.name.clone(),
            // 101, 100, then public 72–66, then snap/1, xpre/2 and xpre/1
            caps: cfg
                .versions
                .iter()
                .map(|v| Cap::eth(*v))
                .chain(cfg.subs.iter().flat_map(|s| {
                    if *s == Sub::Snap && cfg.offer_snap2 {
                        vec![Sub::Snap2.cap(), s.cap()]
                    } else {
                        s.offer()
                    }
                }))
                .collect(),
        };
        let peers = Self {
            key,
            id: peer_id(&key),
            handshakes: Arc::new(Semaphore::new(cfg.max_handshakes.max(1))),
            dial_handshakes: Arc::new(Semaphore::new(cfg.max_handshakes.max(1))),
            cfg: Arc::new(cfg),
            hello: Arc::new(hello),
            state: Arc::new(Mutex::new(state)),
            events,
            watchers: Arc::new(Mutex::new(Vec::new())),
            start: Instant::now(),
            refused: Arc::new(AtomicU64::new(0)),
            meter: Arc::new(meter::Meter::default()),
            disc: Arc::default(),
        };
        (peers, rx)
    }

    pub fn id(&self) -> PeerId {
        self.id
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Peers dropped for a wrong hash at, or no answer about, a required block.
    pub fn required_refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// Peer traffic and connection lifecycle counters.
    pub fn meter(&self) -> meter::MeterSnapshot {
        self.meter.snapshot()
    }

    /// Discovery packet and table-operation counters (shared with discv4 and discv5).
    pub fn disc_meter(&self) -> Arc<crate::disc_meter::DiscMeter> {
        self.disc.clone()
    }

    pub fn peer_count(&self) -> usize {
        lock(&self.state).peers.len()
    }

    /// whether `--p2p.asmap` loaded a map (`xone_peers_by_asn` has series).
    pub fn asmap_loaded(&self) -> bool {
        self.cfg.asmap.is_some()
    }

    pub fn peer_ids(&self) -> Vec<PeerId> {
        lock(&self.state).peers.keys().copied().collect()
    }

    /// Highest advertised `name/version` in `caps`, or 0.
    fn cap_ver(caps: &[String], name: &str) -> u64 {
        let p = format!("{name}/");
        caps.iter()
            .filter_map(|c| c.strip_prefix(&p)?.parse().ok())
            .max()
            .unwrap_or(0)
    }

    /// The connected peers with their Hello name and capabilities, direction, address and trust.
    pub fn snapshot(&self) -> Vec<PeerSnapshot> {
        let st = lock(&self.state);
        st.peers
            .iter()
            .map(|(id, e)| PeerSnapshot {
                id: *id,
                name: e.name.clone(),
                caps: e.caps.clone(),
                eth_version: e.eth_version,
                snap_version: Self::cap_ver(&e.caps, "snap"),
                remote: e.addr,
                inbound: e.inbound,
                trusted: st.trust.is_trusted(id),
                r#static: st.trust.is_static(id),
                asn: self
                    .cfg
                    .asmap
                    .as_deref()
                    .zip(e.addr)
                    .and_then(|(m, a)| m.asn(a.ip())),
            })
            .collect()
    }

    /// whether a dial of `id` at `ip` would exceed `--p2p.outbound-per-group`, so the
    /// dialer skips it. Static and trusted peers are never skipped.
    pub fn outbound_group_full(&self, id: &PeerId, ip: std::net::IpAddr) -> bool {
        let cap = self.cfg.max_outbound_per_group;
        if cap == 0 {
            return false;
        }
        let st = lock(&self.state);
        if st.trust.is_trusted(id) {
            return false;
        }
        let connected: Vec<Connected> = st
            .peers
            .iter()
            .map(|(p, e)| Connected {
                id: *p,
                trusted: st.trust.is_trusted(p),
                inbound: e.inbound,
                addr: e.addr.map(|a| a.ip()),
            })
            .collect();
        outbound_group_full(&connected, ip, cap, self.cfg.asmap.as_deref())
    }

    /// Whether `id` is a trusted or static peer.
    pub fn is_trusted(&self, id: &PeerId) -> bool {
        lock(&self.state).trust.is_trusted(id)
    }

    pub fn add_trusted(&self, id: PeerId) {
        lock(&self.state).trust.add_trusted(id);
    }

    pub fn add_static(&self, id: PeerId) {
        lock(&self.state).trust.add_static(id);
    }

    /// Sets the node allowlist; `None` turns it off. Connected peers that are not
    /// listed are closed with `UselessPeer` (geth `DiscUselessPeer`) right away.
    pub fn set_allowlist(&self, ids: Option<Vec<PeerId>>) {
        let mut st = lock(&self.state);
        st.allow = ids.map(|v| v.into_iter().collect());
        let out: Vec<PeerId> = match &st.allow {
            Some(a) => st
                .peers
                .keys()
                .filter(|p| !a.contains(*p))
                .copied()
                .collect(),
            None => Vec::new(),
        };
        for p in out {
            if let Some(e) = st.peers.remove(&p) {
                // a full queue drops `tx` right after, which ends the session too
                let _ = e.tx.try_send(Cmd::Close(DisconnectReason::UselessPeer));
            }
            st.gossip.remove_peer(&p);
        }
    }

    /// The allowlist in force, sorted; `None` when off.
    pub fn allowlist(&self) -> Option<Vec<PeerId>> {
        lock(&self.state).allow.as_ref().map(|a| {
            let mut v: Vec<PeerId> = a.iter().copied().collect();
            v.sort();
            v
        })
    }

    /// Whether node `id` may connect: not banned, and on the allowlist when one is set.
    pub fn is_allowed(&self, id: &PeerId) -> bool {
        let st = lock(&self.state);
        !st.banned.contains(id) && st.allow.as_ref().is_none_or(|a| a.contains(id))
    }

    /// Bans node `id` and closes its session. `Ok(false)` when it was banned already; an
    /// error at [`MAX_BANS`].
    pub fn ban(&self, id: PeerId) -> Result<bool, String> {
        let mut st = lock(&self.state);
        if st.banned.contains(&id) {
            return Ok(false);
        }
        if st.banned.len() >= MAX_BANS {
            return Err(format!("at most {MAX_BANS} banned nodes; unban one first"));
        }
        st.banned.insert(id);
        if let Some(e) = st.peers.remove(&id) {
            // a full queue drops `tx` right after, which ends the session too
            let _ = e.tx.try_send(Cmd::Close(DisconnectReason::UselessPeer));
        }
        st.gossip.remove_peer(&id);
        Ok(true)
    }

    /// Lifts the ban of `id`; true when it was banned. Its score and marks are as they were.
    pub fn unban(&self, id: &PeerId) -> bool {
        lock(&self.state).banned.remove(id)
    }

    /// The banned node ids, sorted.
    pub fn banned(&self) -> Vec<PeerId> {
        lock(&self.state).banned.iter().copied().collect()
    }

    /// Drops the trusted mark of `id` (geth `RemoveTrustedPeer`); a connected peer stays.
    pub fn remove_trusted(&self, id: &PeerId) {
        lock(&self.state).trust.remove_trusted(id);
    }

    /// Drops `id` from the static set and closes its session with `Requested` (geth `RemovePeer`).
    /// True when a session was closed.
    pub fn remove_static(&self, id: &PeerId) -> bool {
        let mut st = lock(&self.state);
        st.trust.remove_static(id);
        let Some(e) = st.peers.remove(id) else {
            return false;
        };
        // a full queue drops `tx` right after, which ends the session too
        let _ = e.tx.try_send(Cmd::Close(DisconnectReason::Requested));
        st.gossip.remove_peer(id);
        true
    }

    fn reserved(st: &State, id: &PeerId) -> bool {
        st.trust.is_trusted(id) || st.trust.is_static(id)
    }

    /// drop non-reserved sessions and refuse new ones. Trusted and static peers stay.
    /// Bans and reputation scores are not changed.
    pub fn drop_non_reserved(&self) -> usize {
        let mut st = lock(&self.state);
        st.deny_unreserved = true;
        let drop: Vec<PeerId> = st
            .peers
            .keys()
            .copied()
            .filter(|id| !Self::reserved(&st, id))
            .collect();
        let n = drop.len();
        for id in drop {
            if let Some(e) = st.peers.remove(&id) {
                let _ = e.tx.try_send(Cmd::Close(DisconnectReason::TooManyPeers));
                st.gossip.remove_peer(&id);
            }
        }
        n
    }

    /// admit non-reserved peers again. Does not change bans or scores.
    pub fn accept_non_reserved(&self) {
        lock(&self.state).deny_unreserved = false;
    }

    pub fn unreserved_denied(&self) -> bool {
        lock(&self.state).deny_unreserved
    }

    /// The configuration this set of sessions was opened with (a new owner checks it).
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The head we announce in the Status of new sessions.
    pub fn set_head(&self, head: B256, td: U256) {
        lock(&self.state).head = (head, td);
    }

    /// The head and total difficulty the next Status names.
    pub fn local_head(&self) -> (B256, U256) {
        lock(&self.state).head
    }

    /// Head number and timestamp used for eth/69–72 Status and ForkID.
    pub fn set_head_view(&self, number: u64, time: u64) {
        let mut st = lock(&self.state);
        st.head_number = number;
        st.head_time = time;
        let now = Instant::now();
        for e in st.peers.values_mut() {
            e.behind_since = behind_since(e.behind_since, e.latest, number, now);
        }
        // BlockRangeUpdate (eth/69+) when the head has moved RANGE_STEP blocks (or back) since the last one
        if !self.cfg.ethereum_rules
            || (number > st.range_sent && number - st.range_sent < RANGE_STEP)
            || number == st.range_sent
        {
            return;
        }
        st.range_sent = number;
        let latest_hash = st.head.0;
        if latest_hash == B256::ZERO {
            return;
        }
        let body = alloy_rlp::encode(eth::BlockRange {
            earliest: st.earliest.min(number),
            latest: number,
            latest_hash,
        });
        for e in st.peers.values().filter(|e| e.eth_version >= 69) {
            let msg = Message::Opaque {
                code: codes::BLOCK_RANGE_UPDATE,
                item: eth::Raw(body.clone().into()),
            };
            let _ = e.tx.try_send(Cmd::Send(msg));
        }
    }

    /// Our fork id for the ENR `eth` entry (EIP-2124), `None` unless the Ethereum rules are on.
    pub fn enr_eth(&self) -> Option<eth::StatusForkId> {
        if !self.cfg.ethereum_rules {
            return None;
        }
        let (n, t) = {
            let st = lock(&self.state);
            (st.head_number, st.head_time)
        };
        let f = self.cfg.fork_schedule.id(self.cfg.genesis, n, t);
        Some(eth::StatusForkId {
            hash: f.hash,
            next: f.next,
        })
    }

    /// Whether a discovered node with this ENR `eth` entry may be dialed: with the Ethereum rules
    /// on, a fork id that EIP-2124 refuses is not; a record without `eth` is allowed (geth).
    pub fn enr_eth_ok(&self, theirs: Option<eth::StatusForkId>) -> bool {
        let Some(t) = theirs.filter(|_| self.cfg.ethereum_rules) else {
            return true;
        };
        let (n, time) = {
            let st = lock(&self.state);
            (st.head_number, st.head_time)
        };
        self.cfg
            .fork_schedule
            .validate(
                self.cfg.genesis,
                n,
                time,
                xone_chainspec::ForkId {
                    hash: t.hash,
                    next: t.next,
                },
            )
            .is_ok()
    }

    /// The lowest block this node serves (`earliest` of eth/69 Status and `BlockRangeUpdate`).
    pub fn set_earliest(&self, earliest: u64) {
        lock(&self.state).earliest = earliest;
    }

    /// Count one useful answer from `id` (positive reputation): when the table is full on an
    /// Ethereum chain, the trailing peer that answered least gives up its slot first.
    pub fn credit(&self, id: &PeerId) {
        if let Some(e) = lock(&self.state).peers.get_mut(id) {
            e.useful = e.useful.saturating_add(1);
        }
    }

    /// Requests `id` answered with data since it connected; `None` when it is not connected.
    pub fn useful(&self, id: &PeerId) -> Option<u64> {
        lock(&self.state).peers.get(id).map(|e| e.useful)
    }

    /// disconnect one random unprotected peer of a full slot category ([`dropper::pick`]);
    /// `r` is a random number. Returns the peer and whether it held an inbound slot.
    pub fn drop_one(&self, r: u64) -> Option<(PeerId, bool)> {
        let cands: Vec<dropper::Cand> = {
            let st = lock(&self.state);
            st.peers
                .iter()
                .map(|(id, e)| dropper::Cand {
                    id: *id,
                    inbound: e.inbound,
                    started: e.started,
                    reserved: Self::reserved(&st, id),
                    score: e.inclusion,
                })
                .collect()
        };
        let max_in = max_inbound(self.cfg.max_peers, self.cfg.dial_ratio);
        let id = dropper::pick(&cands, Instant::now(), self.cfg.max_peers, max_in, r)?;
        let inbound = cands.iter().any(|c| c.id == id && c.inbound);
        self.disconnect(&id, DisconnectReason::TooManyPeers)
            .then_some((id, inbound))
    }

    /// a canonical block was imported; `first` counts, per peer, the transactions in it that
    /// the peer delivered first. Every inclusion score decays, then these are added.
    pub fn credit_inclusion(&self, first: &BTreeMap<PeerId, u32>) {
        let mut st = lock(&self.state);
        for (id, e) in st.peers.iter_mut() {
            let n = f64::from(first.get(id).copied().unwrap_or(0));
            e.inclusion = e.inclusion * dropper::SCORE_DECAY + n;
        }
    }

    /// Close the session with `reason` without banning the node id.
    pub fn disconnect(&self, id: &PeerId, reason: DisconnectReason) -> bool {
        let mut st = lock(&self.state);
        let Some(e) = st.peers.remove(id) else {
            return false;
        };
        let _ = e.tx.try_send(Cmd::Close(reason));
        st.gossip.remove_peer(id);
        true
    }

    /// Dial `addr`, expecting node `remote`. Bounded by `dial_timeout` and `handshake_timeout`.
    pub async fn dial(&self, addr: SocketAddr, remote: PeerId) -> Result<PeerId, NetError> {
        {
            let st = lock(&self.state);
            if st.closed {
                return Err(NetError::Shutdown);
            }
            if st.deny_unreserved && !Self::reserved(&st, &remote) {
                return Err(NetError::Rejected(DisconnectReason::TooManyPeers));
            }
        }
        // geth `errNetRestrict`: static and trusted peers too
        if !crate::netrestrict::allowed(self.cfg.restrict.as_ref(), addr.ip()) {
            return Err(NetError::NetRestricted(addr.ip()));
        }
        if !self.is_allowed(&remote) {
            return Err(NetError::Rejected(DisconnectReason::UselessPeer));
        }
        // a family outside --p2p.onlynet is refused like --netrestrict
        if !self.cfg.onlynet.allows(&addr) {
            return Err(NetError::NetRestricted(addr.ip()));
        }
        if let Some(proxy) = self.cfg.proxy {
            let tcp = crate::socks5::connect(proxy, addr, self.cfg.dial_timeout).await?;
            return Box::pin(self.attach_from(tcp, Some(remote), Some(addr))).await;
        }
        let tcp = timeout(self.cfg.dial_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| NetError::Timeout("dial"))??;
        let addr = tcp.peer_addr().ok();
        Box::pin(self.attach_from(tcp, Some(remote), addr)).await
    }

    /// An inbound TCP connection: refused before the handshake when its address is outside
    /// `--netrestrict` (geth `checkInboundConn`), else [`Peers::attach`].
    pub async fn accept(&self, tcp: TcpStream) -> Result<PeerId, NetError> {
        let ip = tcp.peer_addr()?.ip();
        if !crate::netrestrict::allowed(self.cfg.restrict.as_ref(), ip) {
            return Err(NetError::NetRestricted(ip));
        }
        let addr = tcp.peer_addr().ok();
        Box::pin(self.attach_from(tcp, None, addr)).await
    }

    /// Take an inbound connection (`remote` is `None`) or finish an outbound one: handshake
    /// within `handshake_timeout`, admission, then the session task.
    pub async fn attach<Io>(&self, io: Io, remote: Option<PeerId>) -> Result<PeerId, NetError>
    where
        Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.attach_from(io, remote, None).await
    }

    /// [`Peers::attach`] with the socket address `admin_peers` reports for the peer.
    pub async fn attach_from<Io>(
        &self,
        io: Io,
        remote: Option<PeerId>,
        addr: Option<SocketAddr>,
    ) -> Result<PeerId, NetError>
    where
        Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let pool = if remote.is_some() {
            &self.dial_handshakes
        } else {
            &self.handshakes
        };
        let Ok(slot) = pool.try_acquire() else {
            self.meter.handshake("busy");
            return Err(NetError::Rejected(DisconnectReason::TooManyPeers));
        };
        let (conn, rank, head) =
            match timeout(self.cfg.handshake_timeout, self.handshake(io, remote)).await {
                Err(_) => {
                    self.meter.handshake("timeout");
                    return Err(NetError::Timeout("handshake"));
                }
                Ok(Err(e)) => {
                    self.meter.handshake(handshake_failure(&e));
                    return Err(e);
                }
                Ok(Ok(c)) => c,
            };
        drop(slot);
        let id = conn.remote;
        let version = conn.eth_version;
        let subs = conn.subs.clone();
        let name = conn.hello.name.clone();
        let caps: Vec<String> = conn
            .hello
            .caps
            .iter()
            .map(|c| format!("{}/{}", c.name, c.version))
            .collect();
        let inbound = remote.is_none();
        let (tx, rx) = mpsc::channel(self.cfg.outbound_queue.max(1));
        let (own, own_rx) = mpsc::channel(OWN_QUEUE);
        let mut conn = Some(conn);
        let outcome = {
            let mut st = lock(&self.state);
            if st.closed {
                Err(DisconnectReason::Quitting)
            } else if st.deny_unreserved && !Self::reserved(&st, &id) {
                Err(DisconnectReason::TooManyPeers)
            } else {
                let banned = st.score.is_banned(&id, self.now_ms());
                // oldest first: `admit` evicts the newest ordinary peer
                let mut by_age: Vec<(u64, PeerId, bool, Option<std::net::IpAddr>)> = st
                    .peers
                    .iter()
                    .map(|(p, e)| (e.seq, *p, e.inbound, e.addr.map(|a| a.ip())))
                    .collect();
                by_age.sort_unstable();
                let connected: Vec<Connected> = by_age
                    .into_iter()
                    .map(|(_, p, inbound, addr)| Connected {
                        id: p,
                        trusted: st.trust.is_trusted(&p),
                        inbound,
                        addr,
                    })
                    .collect();
                let max_in = max_inbound(self.cfg.max_peers, self.cfg.dial_ratio);
                let mut adm = admit(
                    &st.trust,
                    banned,
                    &connected,
                    self.cfg.max_peers,
                    max_in,
                    &id,
                    inbound,
                );
                // full: a peer that has trailed our head for a long time gives up its slot. An
                // inbound candidate takes only an inbound slot, so the dial share stays.
                if adm == Admission::Reject(DisconnectReason::TooManyPeers)
                    && self.cfg.ethereum_rules
                    && connected.len() >= self.cfg.max_peers
                {
                    let now = Instant::now();
                    let stale = stale::pick(
                        st.peers
                            .iter()
                            .filter(|(p, e)| !st.trust.is_trusted(p) && (!inbound || e.inbound))
                            .map(|(p, e)| (*p, e.useful, e.latest, e.behind_since)),
                        now,
                        self.cfg.stale_after,
                    );
                    if let Some(v) = stale {
                        adm = Admission::AcceptEvicting(v);
                    }
                }
                match adm {
                    Admission::Reject(r) => Err(r),
                    _ if inbound
                        && !st.trust.is_trusted(&id)
                        && addr.is_some_and(|a| {
                            prefix_full(
                                &connected,
                                a.ip(),
                                self.cfg.max_inbound_per_prefix,
                                self.cfg.asmap.as_deref(),
                            )
                        }) =>
                    {
                        Err(DisconnectReason::TooManyPeers)
                    }
                    // dials started together can overshoot the cap the dialer checked
                    _ if !inbound
                        && !st.trust.is_trusted(&id)
                        && addr.is_some_and(|a| {
                            outbound_group_full(
                                &connected,
                                a.ip(),
                                self.cfg.max_outbound_per_group,
                                self.cfg.asmap.as_deref(),
                            )
                        }) =>
                    {
                        Err(DisconnectReason::TooManyPeers)
                    }
                    a => {
                        if let Admission::AcceptEvicting(victim) = a {
                            if let Some(v) = st.peers.remove(&victim) {
                                // a full queue drops `tx` right after, which ends the session too
                                let _ = v.tx.try_send(Cmd::Close(DisconnectReason::TooManyPeers));
                            }
                            st.gossip.remove_peer(&victim);
                        }
                        st.next_seq += 1;
                        let seq = st.next_seq;
                        st.gossip.add_peer(id);
                        // Spawned and registered under one lock: the session's first lock waits
                        // for this entry to exist.
                        if let Some(conn) = conn.take() {
                            let task = tokio::spawn(session(
                                conn,
                                self.clone(),
                                Session {
                                    id,
                                    seq,
                                    version,
                                    nested_cells: eth::nested_cells_client(&name),
                                    inbound,
                                    rank,
                                    head,
                                },
                                subs,
                                rx,
                                own_rx,
                            ));
                            st.peers.insert(
                                id,
                                Entry {
                                    seq,
                                    inbound,
                                    name,
                                    caps,
                                    eth_version: version,
                                    addr,
                                    latest: if self.cfg.ethereum_rules && version >= 69 {
                                        rank
                                    } else {
                                        0
                                    },
                                    behind_since: None,
                                    useful: 0,
                                    started: Instant::now(),
                                    inclusion: 0.0,
                                    tx,
                                    own,
                                    task,
                                },
                            );
                        }
                        Ok(())
                    }
                }
            }
        };
        self.meter
            .handshake(if outcome.is_ok() { "ok" } else { "rejected" });
        match (outcome, conn) {
            (Err(r), Some(mut c)) => {
                bye(&mut c, r, self.cfg.disconnect_timeout).await;
                Err(NetError::Rejected(r))
            }
            (Err(r), None) => Err(NetError::Rejected(r)),
            (Ok(()), _) => Ok(id),
        }
    }

    async fn handshake<Io>(
        &self,
        io: Io,
        remote: Option<PeerId>,
    ) -> Result<(Conn<Io>, u64, B256), NetError>
    where
        Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut conn = match remote {
            Some(r) => Conn::connect(io, self.key, r, &self.hello).await?,
            None => Conn::accept(io, self.key, &self.hello).await?,
        };
        conn.set_meter(self.meter.clone());
        let d = self.cfg.disconnect_timeout;
        if conn.remote == self.id {
            bye(&mut conn, DisconnectReason::SelfConnect, d).await;
            return Err(NetError::Rejected(DisconnectReason::SelfConnect));
        }
        if !self.is_allowed(&conn.remote) {
            bye(&mut conn, DisconnectReason::UselessPeer, d).await;
            return Err(NetError::Rejected(DisconnectReason::UselessPeer));
        }
        let f = framing(conn.eth_version);
        let (head, td, head_number, head_time, earliest) = {
            let st = lock(&self.state);
            (
                st.head.0,
                st.head.1,
                st.head_number,
                st.head_time,
                st.earliest,
            )
        };
        let filter = |id: eth::StatusForkId| {
            self.cfg
                .fork_schedule
                .validate(
                    self.cfg.genesis,
                    head_number,
                    head_time,
                    xone_chainspec::ForkId {
                        hash: id.hash,
                        next: id.next,
                    },
                )
                .map_err(StatusError::from)
        };
        let ours_fork = || {
            let f = self
                .cfg
                .fork_schedule
                .id(self.cfg.genesis, head_number, head_time);
            eth::StatusForkId {
                hash: f.hash,
                next: f.next,
            }
        };
        if eth::uses_status69(conn.eth_version) {
            let ours = eth::Status69 {
                version: u32::try_from(conn.eth_version).unwrap_or(0),
                network_id: self.cfg.network_id,
                genesis: self.cfg.genesis,
                fork_id: ours_fork(),
                earliest: earliest.min(head_number),
                latest: head_number,
                latest_hash: head,
            };
            conn.send(codes::STATUS, &alloy_rlp::encode(&ours)).await?;
            let (code, body) = conn.recv().await?;
            if code != codes::STATUS {
                bye(&mut conn, DisconnectReason::ProtocolError, d).await;
                return Err(NetError::Protocol("first eth message is not Status"));
            }
            let theirs = eth::Status69::decode(&mut body.as_slice()).map_err(NetError::from)?;
            let checked = theirs
                .validate(self.cfg.network_id, self.cfg.genesis, conn.eth_version)
                .and_then(|()| {
                    if self.cfg.ethereum_rules {
                        filter(theirs.fork_id)
                    } else {
                        Ok(())
                    }
                });
            match checked {
                // eth/69 has no total difficulty: the peer ranks by its latest block.
                Ok(()) => Ok((conn, theirs.latest, theirs.latest_hash)),
                Err(e) => {
                    bye(&mut conn, DisconnectReason::SubprotocolError, d).await;
                    Err(e.into())
                }
            }
        } else if self.cfg.ethereum_rules && eth::uses_status68(conn.eth_version) {
            let ours = eth::Status68 {
                version: u32::try_from(conn.eth_version).unwrap_or(0),
                network_id: self.cfg.network_id,
                td,
                head,
                genesis: self.cfg.genesis,
                fork_id: ours_fork(),
            };
            conn.send(codes::STATUS, &alloy_rlp::encode(&ours)).await?;
            let (code, body) = conn.recv().await?;
            if code != codes::STATUS {
                bye(&mut conn, DisconnectReason::ProtocolError, d).await;
                return Err(NetError::Protocol("first eth message is not Status"));
            }
            let theirs =
                eth::exact::<eth::Status68>(&body).map_err(|_| NetError::Protocol("status"))?;
            let checked = theirs
                .validate(self.cfg.network_id, self.cfg.genesis, conn.eth_version)
                .and_then(|()| filter(theirs.fork_id));
            match checked {
                // Status68 has no block number and the TD of a post-Merge chain is constant: on
                // Ethereum chains an eth/68 peer ranks 0, below every eth/69+ peer that
                // announced a head, instead of a saturated TD above them all.
                Ok(()) => Ok((conn, 0, theirs.head)),
                Err(e) => {
                    bye(&mut conn, DisconnectReason::SubprotocolError, d).await;
                    Err(e.into())
                }
            }
        } else {
            let ours = Status62 {
                version: u32::try_from(conn.eth_version).unwrap_or(0),
                network_id: self.cfg.network_id,
                td,
                head,
                genesis: self.cfg.genesis,
            };
            let (code, body) = eth::encode(f, &Message::Status(ours))?;
            conn.send(code, &body).await?;
            let (code, body) = conn.recv().await?;
            if code != codes::STATUS {
                bye(&mut conn, DisconnectReason::ProtocolError, d).await;
                return Err(NetError::Protocol("first eth message is not Status"));
            }
            let Message::Status(theirs) = eth::decode(f, code, &body)? else {
                return Err(NetError::Protocol("status"));
            };
            let local = Local {
                network_id: self.cfg.network_id,
                genesis: self.cfg.genesis,
            };
            match theirs.validate(&local, conn.eth_version) {
                Ok(rank) => Ok((conn, rank, theirs.head)),
                Err(e) => {
                    bye(&mut conn, DisconnectReason::SubprotocolError, d).await;
                    Err(e.into())
                }
            }
        }
    }

    /// Queue `msg` for one peer. Never waits: a full queue is [`NetError::Busy`].
    /// A second event stream. Messages are `try_send`'d so a slow
    /// listener cannot stall the live follower's event queue.
    pub fn subscribe(&self) -> mpsc::Receiver<Event> {
        let cap = self.cfg.event_queue.max(1);
        let (tx, rx) = mpsc::channel(cap);
        self.watchers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(tx);
        rx
    }

    fn fanout(&self, ev: &Event) {
        self.watchers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|tx| tx.try_send(ev.clone()).is_ok());
    }

    pub fn send(&self, to: &PeerId, msg: Message) -> Result<(), NetError> {
        let st = lock(&self.state);
        let e = st.peers.get(to).ok_or(NetError::UnknownPeer)?;
        e.tx.try_send(Cmd::Send(msg)).map_err(|_| {
            self.meter.out_full();
            NetError::Busy
        })
    }

    /// Send a `Transactions` packet to every connected peer. Returns how many accepted it.
    /// A full outbound queue is retried once; remaining Busy counts are in the meter, not silent.
    pub fn broadcast_transactions(&self, txs: Vec<eth::Raw>) -> usize {
        if txs.is_empty() {
            return 0;
        }
        let msg = Message::Transactions(txs);
        let ids = self.peer_ids();
        let mut n = 0;
        for p in &ids {
            match self.send(p, msg.clone()) {
                Ok(()) => n += 1,
                Err(NetError::Busy) => {
                    if self.send(p, msg.clone()).is_ok() {
                        n += 1;
                    }
                }
                Err(_) => {}
            }
        }
        n
    }

    /// A peer whose queue is full is unmarked, so a later send of the same message reaches it.
    fn send_bft(
        &self,
        st: &mut State,
        to: &[PeerId],
        hash: &B256,
        msg: &BftMessage,
        own: bool,
    ) -> usize {
        let mut sent = 0;
        for p in to {
            let Some(e) = st.peers.get(p) else { continue };
            let q = if own { &e.own } else { &e.tx };
            if q.try_send(Cmd::Send(Message::Bft(msg.clone()))).is_ok() {
                sent += 1;
            } else {
                self.meter.out_full();
                st.gossip.unmark(p, hash);
            }
        }
        sent
    }

    /// Send our own BFT message to every peer that has not seen it. Returns the peers reached.
    pub fn broadcast_bft(&self, msg: &BftMessage) -> usize {
        let mut st = lock(&self.state);
        let (hash, to) = st.gossip.originate(msg);
        self.send_bft(&mut st, &to, &hash, msg, true)
    }

    /// After verifying a BFT message received from `from`: send it to the others, once each.
    pub fn relay_bft(&self, msg: &BftMessage, from: &PeerId) -> usize {
        let mut st = lock(&self.state);
        let hash = keccak256(msg.encode_body());
        let to = st.gossip.targets(&hash, Some(from));
        self.send_bft(&mut st, &to, &hash, msg, false)
    }

    /// Count one offence the application found in a message of `id` that the wire layer could not judge (a
    /// BFT message whose signature or signer fails). Past the threshold the session ends and
    /// the peer is banned as for a wire offence. Returns whether the session was ended.
    pub fn report(&self, id: &PeerId, offence: Offence) -> bool {
        self.offend(id, offence).is_err() && self.disconnect(id, DisconnectReason::SubprotocolError)
    }

    /// Count one offence of `id`. `Err` means: end the session.
    fn offend(&self, id: &PeerId, offence: Offence) -> Result<(), DisconnectReason> {
        let now = self.now_ms();
        let mut st = lock(&self.state);
        let trusted = st.trust.is_trusted(id);
        match st.score.record(now, id, offence, trusted) {
            Verdict::Keep => Ok(()),
            Verdict::Disconnect { .. } => Err(DisconnectReason::SubprotocolError),
        }
    }

    /// Close every session and return within about `shutdown_grace`. Sessions get a Disconnect
    /// (reason Quitting); those that do not end in time are aborted. New connections are refused.
    pub async fn shutdown(&self) -> ShutdownReport {
        let entries = {
            let mut st = lock(&self.state);
            st.closed = true;
            std::mem::take(&mut st.peers)
        };
        let mut aborts = Vec::new();
        let mut tasks = Vec::new();
        for e in entries.into_values() {
            // A full queue is dropped with the entry: the session sees its channel closed.
            let _ = e.tx.try_send(Cmd::Close(DisconnectReason::Quitting));
            aborts.push(e.task.abort_handle());
            tasks.push(e.task);
        }
        let total = aborts.len();
        if timeout(self.cfg.shutdown_grace, join_all(tasks))
            .await
            .is_ok()
        {
            return ShutdownReport {
                closed: total,
                aborted: 0,
            };
        }
        let mut aborted = 0;
        for a in aborts {
            if !a.is_finished() {
                a.abort();
                aborted += 1;
            }
        }
        ShutdownReport {
            closed: total - aborted,
            aborted,
        }
    }

    /// Close every live session with `Quitting`, without marking the pool permanently shut down.
    /// Used by `admin_stopNetwork` so a later start can accept and dial again.
    pub async fn disconnect_all(&self) -> ShutdownReport {
        let entries = {
            let mut st = lock(&self.state);
            std::mem::take(&mut st.peers)
        };
        let mut aborts = Vec::new();
        let mut tasks = Vec::new();
        for e in entries.into_values() {
            let _ = e.tx.try_send(Cmd::Close(DisconnectReason::Quitting));
            aborts.push(e.task.abort_handle());
            tasks.push(e.task);
        }
        let total = aborts.len();
        if timeout(self.cfg.shutdown_grace, join_all(tasks))
            .await
            .is_ok()
        {
            return ShutdownReport {
                closed: total,
                aborted: 0,
            };
        }
        let mut aborted = 0;
        for a in aborts {
            if !a.is_finished() {
                a.abort();
                aborted += 1;
            }
        }
        ShutdownReport {
            closed: total - aborted,
            aborted,
        }
    }

    /// Refuse or admit new sessions (`admin_stopNetwork` / `admin_startNetwork`).
    pub fn set_closed(&self, closed: bool) {
        lock(&self.state).closed = closed;
    }
}

#[derive(Clone, Copy)]
struct Session {
    id: PeerId,
    seq: u64,
    version: u64,
    /// The peer is geth v1.17.5 or older: `GetCells` / `Cells` go out nested.
    nested_cells: bool,
    inbound: bool,
    rank: u64,
    head: B256,
}

/// Capacity of the per-peer queue for our own BFT messages (a few rounds of vote, timeout, sync info).
const OWN_QUEUE: usize = 16;

/// Message classes and their per-peer queue (ADR-007 section 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// Q1: 256, drop oldest.
    Bft,
    /// Q3: 16, reject and score.
    Block,
    /// Q7: 8 requests we must serve, disconnect.
    Request,
    /// No row in the ADR; 64 unsolicited-or-pending responses, reject and score. ponytail:
    /// request tracking makes a response without a request an offence.
    Response,
    /// Q5: 128, reject, no score.
    Tx,
}

struct Queues {
    bft: BoundedQueue<Message>,
    block: BoundedQueue<Message>,
    request: BoundedQueue<Message>,
    response: BoundedQueue<Message>,
    tx: BoundedQueue<Message>,
}

impl Queues {
    fn new() -> Self {
        Self {
            bft: BoundedQueue::new(256, Overflow::DropOldest),
            block: BoundedQueue::new(16, Overflow::Reject),
            request: BoundedQueue::new(8, Overflow::DisconnectPeer),
            response: BoundedQueue::new(64, Overflow::Reject),
            tx: BoundedQueue::new(128, Overflow::Reject),
        }
    }

    fn push(&mut self, c: Class, m: Message) -> Push<Message> {
        match c {
            Class::Bft => &mut self.bft,
            Class::Block => &mut self.block,
            Class::Request => &mut self.request,
            Class::Response => &mut self.response,
            Class::Tx => &mut self.tx,
        }
        .push(m)
    }

    /// Consensus first, then blocks, requests, responses, transactions (ADR-007 section 3).
    fn pop(&mut self) -> Option<Message> {
        self.bft
            .pop()
            .or_else(|| self.block.pop())
            .or_else(|| self.request.pop())
            .or_else(|| self.response.pop())
            .or_else(|| self.tx.pop())
    }

    fn is_empty(&self) -> bool {
        self.bft.is_empty()
            && self.block.is_empty()
            && self.request.is_empty()
            && self.response.is_empty()
            && self.tx.is_empty()
    }
}

fn class(m: &Message) -> Option<Class> {
    Some(match m {
        Message::Bft(_) => Class::Bft,
        Message::NewBlock(_) | Message::NewBlockHashes(_) => Class::Block,
        Message::GetBlockHeaders { .. }
        | Message::GetBlockBodies { .. }
        | Message::GetReceipts { .. }
        | Message::GetPooledTransactions { .. }
        | Message::GetBlockAccessLists { .. }
        | Message::GetCells { .. } => Class::Request,
        Message::BlockHeaders { .. }
        | Message::BlockBodies { .. }
        | Message::Receipts { .. }
        | Message::BlockAccessLists { .. }
        | Message::Cells { .. } => Class::Response,
        // pooled-tx answers are shed with tx gossip when the app is slow; as responses
        // they filled the queue during an app stall and dropped every peer that answered us
        Message::Transactions(_)
        | Message::NewPooledHashes(_)
        | Message::PooledTransactions { .. } => Class::Tx,
        Message::Sub { sub, code, .. } if sub.is_request(*code) => Class::Request,
        Message::Sub { .. } => Class::Response,
        Message::Opaque { code, .. } => match *code {
            codes::POOLED_TXS => Class::Tx,
            codes::GET_NODE_DATA => Class::Request,
            // geth-XDC announces its range on eth/101 (`xdpos2rid`, `eth/protocols/eth/handler.go:306`);
            // nothing here reads it, so it takes no slot of the response queue
            codes::BLOCK_RANGE_UPDATE => return None,
            _ => Class::Response,
        },
        // Status after the handshake is a violation, handled by the caller; 0x08 (legacy OrderTx) is drained.
        Message::Status(_) | Message::Drained { .. } => return None,
    })
}

/// Request id of the required-block challenge under eth/101. The application counts up from 1.
const CHALLENGE_ID: u64 = u64::MAX;

/// The required-block check of one session: one header request at a time, the next entry after
/// each good answer.
struct Challenge {
    next: usize,
    deadline: Instant,
    /// The next request is not sent yet.
    unsent: bool,
}

impl Peers {
    fn challenge_request(&self, f: Framing, idx: usize) -> Message {
        let n = self.cfg.required_blocks.get(idx).map_or(0, |(n, _)| *n);
        Message::GetBlockHeaders {
            id: (f == Framing::RequestId).then_some(CHALLENGE_ID),
            query: eth::GetHeaders {
                origin: eth::Origin::Number(n),
                amount: 1,
                skip: 0,
                reverse: false,
            },
        }
    }

    /// The answer to the outstanding challenge. Like geth: an empty answer means the peer has not
    /// reached the height (kept); one header with another hash, or more than one header, is a refusal.
    fn on_challenge(
        &self,
        id: &PeerId,
        c: &mut Option<Challenge>,
        headers: &[Header],
    ) -> Result<(), DisconnectReason> {
        let Some(ch) = c.as_mut() else { return Ok(()) };
        let Some(&(number, want)) = self.cfg.required_blocks.get(ch.next) else {
            *c = None;
            return Ok(());
        };
        let refuse = |got: String| {
            self.refused.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                "peer refused  id={}  reason=required-block  number={number}  want={want}  got={got}",
                short(id)
            );
            Err(DisconnectReason::UselessPeer)
        };
        match headers {
            [] => *c = None,
            [h] if h.number == number && h.hash() == want => {
                ch.next += 1;
                ch.deadline = Instant::now() + self.cfg.required_timeout;
                ch.unsent = true;
                if ch.next >= self.cfg.required_blocks.len() {
                    *c = None;
                }
            }
            [h] => return refuse(format!("{} at {}", h.hash(), h.number)),
            _ => return refuse(format!("{} headers", headers.len())),
        }
        Ok(())
    }

    fn enqueue(&self, id: &PeerId, q: &mut Queues, msg: Message) -> Result<(), DisconnectReason> {
        let Some(c) = class(&msg) else { return Ok(()) };
        match q.push(c, msg) {
            Push::Accepted => Ok(()),
            Push::Evicted(_) | Push::Full(_) => {
                self.meter.in_full();
                Ok(())
            }
            Push::Rejected(m) if matches!(c, Class::Block | Class::Response) => {
                let r = self.offend(id, Offence::RateExceeded);
                if r.is_err() {
                    tracing::debug!(target: "xone_net::peer", "peer {}: {c:?} queue full, code {} rejected, rate score past threshold", short(id), m.code());
                }
                r
            }
            Push::Rejected(_) => {
                self.meter.in_full();
                Ok(())
            }
            Push::Disconnect(m) => {
                tracing::debug!(target: "xone_net::peer", "peer {}: {c:?} queue full, code {} ends the session", short(id), m.code());
                self.offend(id, Offence::RateExceeded)?;
                Err(DisconnectReason::SubprotocolError)
            }
        }
    }

    /// One inbound eth message. `Err` ends the session.
    fn on_message(
        &self,
        s: &Session,
        subs: &[(Sub, u64)],
        code: u64,
        body: &[u8],
        q: &mut Queues,
        challenge: &mut Option<Challenge>,
    ) -> Result<(), DisconnectReason> {
        // snap/1 and xpre/1: carried as bytes, decoded by the application
        if let Some((sub, base)) = subs
            .iter()
            .find(|(sub, base)| code >= *base && code < base + sub.codes())
        {
            let msg = Message::Sub {
                sub: *sub,
                code: code - base,
                body: body.to_vec().into(),
            };
            return self.enqueue(&s.id, q, msg);
        }
        if codes::is_bft(code) {
            // Strict decode, size cap and dedup: malformed and oversized BFT messages are scored
            // and dropped (geth drops them silently), the session goes on until the threshold.
            let r = lock(&self.state).gossip.receive(&s.id, code, body);
            return match r {
                Receive::Accepted { msg, .. } => self.enqueue(&s.id, q, Message::Bft(msg)),
                Receive::Reject(off) => self.offend(&s.id, off),
                Receive::Duplicate | Receive::UnknownPeer => Ok(()),
            };
        }
        match eth::decode_for_layout(framing(s.version), s.version, code, body, self.cfg.subnet) {
            Ok(Message::Status(_)) => Err(DisconnectReason::ProtocolError),
            // eth/100 has no request id: the first answer after the challenge is its answer
            Ok(Message::BlockHeaders { id, headers })
                if challenge.is_some()
                    && id.is_none_or(|i| i == CHALLENGE_ID)
                    && !challenge.as_ref().is_some_and(|c| c.unsent) =>
            {
                self.on_challenge(&s.id, challenge, &headers)
            }
            Ok(msg) => {
                if let Message::Opaque {
                    code: codes::BLOCK_RANGE_UPDATE,
                    item,
                } = &msg
                {
                    if !eth::block_range_valid(&item.0) {
                        tracing::debug!(target: "xone_net::peer", "peer {}: invalid BlockRangeUpdate", short(&s.id));
                        return Err(DisconnectReason::SubprotocolError);
                    }
                    if let Some((_, latest, _)) = eth::block_range(&item.0) {
                        let mut st = lock(&self.state);
                        let head = st.head_number;
                        if let Some(e) = st.peers.get_mut(&s.id) {
                            e.latest = latest;
                            e.behind_since =
                                behind_since(e.behind_since, latest, head, Instant::now());
                        }
                    }
                }
                self.enqueue(&s.id, q, msg)
            }
            Err(e) => {
                // Like geth, an undecodable data-plane message ends the session, trusted or not.
                tracing::debug!(target: "xone_net::peer", "peer {}: undecodable eth/{} message {code} ({} bytes): {e}", short(&s.id), s.version, body.len());
                let _ = self.offend(&s.id, Offence::Malformed);
                Err(DisconnectReason::SubprotocolError)
            }
        }
    }
}

/// The next command for the writer: our own BFT messages first, then the shared queue. A closed
/// `own` is skipped: the entry is dropped together with a queued Close, which must still be read.
async fn next_cmd(own: &mut mpsc::Receiver<Cmd>, rx: &mut mpsc::Receiver<Cmd>) -> Option<Cmd> {
    tokio::select! {
        biased;
        Some(c) = own.recv() => Some(c),
        c = rx.recv() => c,
    }
}

async fn session<Io>(
    mut conn: Conn<Io>,
    p: Peers,
    s: Session,
    subs: Vec<(Sub, u64)>,
    mut rx: mpsc::Receiver<Cmd>,
    mut own_rx: mpsc::Receiver<Cmd>,
) where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let f = framing(s.version);
    // sent before the application hears of the peer, so that under eth/100 the first header
    // answer is the challenge's
    let mut challenge = None;
    if !p.cfg.required_blocks.is_empty() {
        if let Ok((code, body)) = eth::encode_for(f, s.version, &p.challenge_request(f, 0)) {
            match timeout(p.cfg.write_timeout, conn.send(code, &body)).await {
                Ok(Ok(())) => {
                    challenge = Some(Challenge {
                        next: 0,
                        deadline: Instant::now() + p.cfg.required_timeout,
                        unsent: false,
                    });
                }
                _ => return session_end(&p, &s, conn, DisconnectReason::NetworkError, true).await,
            }
        }
    }
    let ev = Event::Connected {
        peer: s.id,
        version: s.version,
        rank: s.rank,
        head: s.head,
        inbound: s.inbound,
        subs: subs.iter().map(|(x, _)| *x).collect(),
    };
    p.fanout(&ev);
    let _ = p.events.send(ev).await;
    let mut q = Queues::new();
    // A Ping goes out every `ping_interval` whatever other traffic flows, as in geth: only a
    // Pong answers it, so a peer that talks but never answers is still dropped.
    // `ping` is the unanswered one: (Pong count when it was sent, deadline).
    let mut next_ping = Instant::now() + p.cfg.ping_interval;
    let mut ping: Option<(u64, Instant)> = None;
    // set when the peer sent Disconnect: its reason is what the metrics report
    let mut remote_reason = None;
    // the last wire codes each way, for the session-end debug line
    let mut wire = WireTail::default();
    // (reason, true if the connection is already gone and no Disconnect can be sent)
    let (reason, gone) = loop {
        let last_rx = conn.last_rx();
        if ping.is_some_and(|(sent_at, _)| conn.pongs() != sent_at) {
            ping = None;
        }
        let ping_wake = ping.map_or(next_ping, |(_, deadline)| deadline);
        tokio::select! {
            biased;
            cmd = next_cmd(&mut own_rx, &mut rx) => match cmd {
                Some(Cmd::Send(Message::Sub { sub, code, body })) => {
                    // a capability the peer does not share is never sent
                    if let Some((_, base)) = subs.iter().find(|(x, _)| *x == sub) {
                        if !sub.is_request(code) {
                            if let Some(waited) = wire.sub_answer_out(Instant::now()) {
                                if waited >= SLOW_SUB_ANSWER {
                                    tracing::debug!(target: "xone_net::peer", "peer {}: {sub:?} answer {code} sent {} ms after its request", short(&s.id), waited.as_millis());
                                }
                            }
                        }
                        match timeout(p.cfg.write_timeout, conn.send(base + code, &body)).await {
                            Ok(Ok(())) => wire.sent(base + code),
                            _ => break (DisconnectReason::NetworkError, true),
                        }
                    }
                }
                Some(Cmd::Send(m)) => {
                    let nest = s.nested_cells
                        && matches!(m, Message::GetCells { .. } | Message::Cells { .. });
                    if let Ok((code, body)) = eth::encode_for(f, s.version, &m) {
                        let body = if nest {
                            match eth::nest_after_id(&body) {
                                Ok(b) => b,
                                Err(_) => continue,
                            }
                        } else {
                            body
                        };
                        // a code the negotiated version does not have would be read as
                        // a later capability's message; it is never sent
                        if code >= eth::codes::message_count(s.version) {
                            tracing::debug!(target: "xone_net::peer", "peer {}: not sent: code {code:#x} is not in eth/{}", short(&s.id), s.version);
                            continue;
                        }
                        match timeout(p.cfg.write_timeout, conn.send(code, &body)).await {
                            Ok(Ok(())) => wire.sent(code),
                            _ => break (DisconnectReason::NetworkError, true),
                        }
                    }
                }
                Some(Cmd::Close(r)) => break (r, false),
                None => break (DisconnectReason::Quitting, false),
            },
            permit = p.events.reserve(), if !q.is_empty() => match permit {
                Ok(permit) => {
                    if let Some(msg) = q.pop() {
                        let ev = Event::Message { peer: s.id, msg };
                        p.fanout(&ev);
                        permit.send(ev);
                    }
                }
                Err(_) => break (DisconnectReason::Quitting, false),
            },
            _ = sleep_until(challenge.as_ref().map_or(last_rx, |c| c.deadline)), if challenge.as_ref().is_some_and(|c| !c.unsent) => {
                p.refused.fetch_add(1, Ordering::Relaxed);
                tracing::warn!("peer refused  id={}  reason=required-block  no answer in {:?}", short(&s.id), p.cfg.required_timeout);
                break (DisconnectReason::UselessPeer, false)
            }
            _ = sleep_until(last_rx + p.cfg.idle_timeout) => break (DisconnectReason::ReadTimeout, false),
            _ = sleep_until(ping_wake) => {
                if let Some((sent_at, _)) = ping {
                    if conn.pongs() == sent_at {
                        // the Pong did not come in time
                        break (DisconnectReason::ReadTimeout, false);
                    }
                    // answered while the session waited on the deadline
                    ping = None;
                }
                if Instant::now() < next_ping {
                    continue;
                }
                match timeout(p.cfg.write_timeout, conn.ping()).await {
                    Ok(Ok(())) => {
                        let now = Instant::now();
                        ping = Some((conn.pongs(), now + p.cfg.pong_timeout));
                        next_ping = now + p.cfg.ping_interval;
                    }
                    _ => break (DisconnectReason::NetworkError, true),
                }
            }
            frame = conn.recv() => {
                match frame {
                    Ok((code, body)) => {
                        wire.received(code);
                        if subs.iter().any(|(x, base)| code >= *base && code < base + x.codes() && x.is_request(code - base)) {
                            wire.sub_request_in(Instant::now());
                        }
                        if let Err(r) = p.on_message(&s, &subs, code, &body, &mut q, &mut challenge) {
                            break (r, false);
                        }
                        if let Some(c) = challenge.as_mut().filter(|c| c.unsent) {
                            let req = p.challenge_request(f, c.next);
                            if let Ok((code, body)) = eth::encode_for(f, s.version, &req) {
                                match timeout(p.cfg.write_timeout, conn.send(code, &body)).await {
                                    Ok(Ok(())) => c.unsent = false,
                                    _ => break (DisconnectReason::NetworkError, true),
                                }
                            }
                        }
                    }
                    Err(NetError::Disconnect(r)) => {
                        remote_reason = Some(r);
                        break (DisconnectReason::NetworkError, true)
                    }
                    Err(NetError::Closed | NetError::Io(_) | NetError::Ecies(_)) => {
                        break (DisconnectReason::NetworkError, true)
                    }
                    Err(NetError::TooLarge { .. }) => {
                        // the cap is checked on the declared size, before the body is read
                        let _ = p.offend(&s.id, Offence::Oversized);
                        break (DisconnectReason::SubprotocolError, false);
                    }
                    Err(_) => {
                        let _ = p.offend(&s.id, Offence::Malformed);
                        break (DisconnectReason::ProtocolError, false);
                    }
                }
            }
        }
    };
    // the peer's Hello client name, still in the table until session_end
    let client = match lock(&p.state).peers.get(&s.id) {
        Some(e) => e.name.clone(),
        None => "?".to_owned(),
    };
    tracing::debug!(
        target: "xone_net::peer",
        "peer {} session ended: local reason {reason:?}, remote reason {remote_reason:?}, client {client:?}, eth/{}, last sent {:?}, last received {:?}",
        short(&s.id),
        s.version,
        wire.sent,
        wire.received
    );
    match remote_reason {
        Some(r) => p.meter.disconnect(r, meter::Side::Remote, &client),
        None => p.meter.disconnect(reason, meter::Side::Local, &client),
    }
    session_end(&p, &s, conn, reason, gone).await
}

/// The last wire message codes (offset included) sent and received in a session, oldest first
/// (which message precedes a peer's Disconnect).
#[derive(Default)]
struct WireTail {
    sent: std::collections::VecDeque<u64>,
    received: std::collections::VecDeque<u64>,
    /// arrival of the snap/xpre requests not yet answered, oldest first (answers are in order)
    sub_pending: std::collections::VecDeque<Instant>,
}

/// besu drops a peer whose snap answer arrives after its request timed out
/// (`BREACH_OF_PROTOCOL_UNSOLICITED_MESSAGE_RECEIVED`); a slower answer is logged.
const SLOW_SUB_ANSWER: Duration = Duration::from_secs(2);

impl WireTail {
    const KEEP: usize = 6;
    fn push(q: &mut std::collections::VecDeque<u64>, code: u64) {
        if q.len() == Self::KEEP {
            q.pop_front();
        }
        q.push_back(code);
    }
    fn sent(&mut self, code: u64) {
        Self::push(&mut self.sent, code);
    }
    fn received(&mut self, code: u64) {
        Self::push(&mut self.received, code);
    }
    fn sub_request_in(&mut self, at: Instant) {
        // a peer cannot grow it without bound: requests past the queue end the session first
        if self.sub_pending.len() == 64 {
            self.sub_pending.pop_front();
        }
        self.sub_pending.push_back(at);
    }
    /// How long the oldest unanswered request waited.
    fn sub_answer_out(&mut self, now: Instant) -> Option<Duration> {
        self.sub_pending
            .pop_front()
            .map(|at| now.saturating_duration_since(at))
    }
}

/// The handshake-outcome label of a failed handshake.
fn handshake_failure(e: &NetError) -> &'static str {
    match e {
        NetError::Rejected(_)
        | NetError::Banned
        | NetError::Status(_)
        | NetError::NoSharedEth(_) => "rejected",
        NetError::Io(_) | NetError::Ecies(_) | NetError::Closed | NetError::Disconnect(_) => {
            "network"
        }
        NetError::Timeout(_) => "timeout",
        _ => "protocol",
    }
}

async fn session_end<Io>(
    p: &Peers,
    s: &Session,
    mut conn: Conn<Io>,
    reason: DisconnectReason,
    gone: bool,
) where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    {
        let mut st = lock(&p.state);
        if st.peers.get(&s.id).is_some_and(|e| e.seq == s.seq) {
            st.peers.remove(&s.id);
            st.gossip.remove_peer(&s.id);
        }
    }
    if !gone {
        bye(&mut conn, reason, p.cfg.disconnect_timeout).await;
    }
    // best effort: the application may have stopped listening
    let sent = timeout(p.cfg.disconnect_timeout, {
        p.fanout(&Event::Disconnected { peer: s.id });
        p.events.send(Event::Disconnected { peer: s.id })
    })
    .await;
    drop(sent);
}

fn short(id: &PeerId) -> String {
    id.0.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod unreserved_tests {
    use super::*;
    use crate::rlpx::PeerId;
    use secp256k1::SecretKey;

    fn peers() -> Peers {
        let k = SecretKey::from_slice(&[7u8; 32]).expect("key");
        Peers::new(Config::new("xone/test", 551, B256::ZERO), k).0
    }

    fn pid(b: u8) -> PeerId {
        PeerId::from([b; 64])
    }

    #[test]
    fn drop_non_reserved_refuses_ordinary_dials_and_keeps_bans() {
        let p = peers();
        let ordinary = pid(1);
        let reserved = pid(2);
        p.add_static(reserved);
        p.ban(ordinary).expect("ban");
        assert_eq!(p.drop_non_reserved(), 0);
        assert!(p.unreserved_denied());
        assert_eq!(p.banned(), vec![ordinary], "bans are unchanged");
        p.accept_non_reserved();
        assert!(!p.unreserved_denied());
        assert_eq!(p.banned(), vec![ordinary]);
    }
}

#[cfg(test)]
mod wire_tail_tests {
    use super::WireTail;

    #[test]
    fn keeps_the_last_six_codes_each_way_oldest_first() {
        let mut w = WireTail::default();
        for c in 0..9u64 {
            w.sent(c);
        }
        w.received(0x14);
        assert_eq!(Vec::from(w.sent.clone()), vec![3, 4, 5, 6, 7, 8]);
        assert_eq!(Vec::from(w.received.clone()), vec![0x14]);
    }

    #[test]
    fn sub_answers_are_timed_against_the_oldest_open_request() {
        use std::time::Duration;
        use tokio::time::Instant;
        let mut w = WireTail::default();
        let t0 = Instant::now();
        assert_eq!(w.sub_answer_out(t0), None);
        w.sub_request_in(t0);
        w.sub_request_in(t0 + Duration::from_secs(1));
        assert_eq!(
            w.sub_answer_out(t0 + Duration::from_secs(3)),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            w.sub_answer_out(t0 + Duration::from_secs(3)),
            Some(Duration::from_secs(2))
        );
        assert_eq!(w.sub_answer_out(t0 + Duration::from_secs(3)), None);
        for i in 0..100 {
            w.sub_request_in(t0 + Duration::from_millis(i));
        }
        assert_eq!(w.sub_pending.len(), 64);
    }
}
