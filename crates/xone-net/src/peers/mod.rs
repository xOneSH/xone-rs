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
pub mod meter;
pub mod score;
mod stale;
pub mod trusted;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use alloy_primitives::{keccak256, B256, U256};
use alloy_rlp::Decodable;
use futures::future::join_all;
use secp256k1::SecretKey;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify, Semaphore};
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

/// Default inbound handshakes in progress at once (`--maxpendpeers 0`).
pub const MAX_HANDSHAKES: usize = 64;

/// Our own dials in handshake at once. Fixed: `--maxpendpeers` sizes only the inbound pool.
pub const DIAL_HANDSHAKES: usize = 64;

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
    /// `--maxpendpeers`: inbound handshakes in progress at once (geth `MaxPendingPeers`); a
    /// further inbound socket is refused busy before any crypto. Our own dials have their own
    /// pool of [`DIAL_HANDSHAKES`] (geth `maxActiveDials`), so silent inbound sockets cannot
    /// block our dials to static peers. 0 is [`MAX_HANDSHAKES`].
    pub max_handshakes: usize,
    /// Messages queued for one peer to send.
    pub outbound_queue: usize,
    /// ADR-007 Q2: events waiting for the application.
    pub event_queue: usize,
    /// Message body bytes held at once on the way to the application; [`EVENT_BYTES`]. Each
    /// [`Peers::subscribe`] watcher has a budget of its own with the same max, so one watcher
    /// holds at most this many message body bytes; a message that does not fit is skipped for
    /// that watcher.
    pub event_bytes: usize,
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
    /// Also advertise snap/2 (EIP-8189) for public Ethereum testers. Off by
    /// default so two xOne nodes keep snap/1 and GetTrieNodes healing.
    pub offer_snap2: bool,
    /// `ChainSpec::pq_profile_tag`: advertised as the version of the `xprof` capability, and a
    /// peer whose tag differs (or that has none while we do, or the reverse) is refused at Hello.
    /// `None` on every chain without a profile row: nothing is advertised or checked.
    pub profile_tag: Option<u32>,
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
            max_handshakes: MAX_HANDSHAKES,
            outbound_queue: 64,
            event_queue: 4096,
            event_bytes: EVENT_BYTES,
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
            offer_snap2: false,
            profile_tag: None,
        }
    }
}

/// Default [`Config::event_bytes`]: the message bodies held at once in `events` and in the
/// node's own queue after it (`xone-node` `chain.rs` `fwd`). Counts alone let those 5120 slots
/// hold 10 MiB each, 50 GiB, while the follower imports a block. Our clients keep one request in
/// flight per peer and ask for about 2 MiB (`xone-snap` `client.rs` `request_bytes`, `chain.rs`
/// `SOFT_LIMIT`), so 50 peers (`max_peers`) answer about 100 MiB; 256 MiB holds that twice, with
/// 56 MiB left for full-size blocks. Past it a session leaves messages in its own queues, whose
/// policies then apply.
pub const EVENT_BYTES: usize = 256 << 20;

/// The shared byte budget of [`Config::event_bytes`].
#[derive(Debug)]
struct Budget {
    held: AtomicUsize,
    max: usize,
    freed: Notify,
}

impl Budget {
    /// `n` more bytes fit, or nothing is held: a message larger than the budget passes alone.
    fn fits(&self, held: usize, n: usize) -> bool {
        held == 0 || held.saturating_add(n) <= self.max
    }

    fn charge(self: &Arc<Self>, n: usize) -> Option<Held> {
        self.charge_if(n, |h| self.fits(h, n))
    }

    /// [`Self::charge`] without the lone-message pass: the bytes held never exceed `max`.
    fn charge_strict(self: &Arc<Self>, n: usize) -> Option<Held> {
        self.charge_if(n, |h| h.checked_add(n).is_some_and(|t| t <= self.max))
    }

    fn charge_if(self: &Arc<Self>, n: usize, ok: impl Fn(usize) -> bool) -> Option<Held> {
        if n == 0 {
            return Some(Held::default());
        }
        self.held
            .try_update(Ordering::AcqRel, Ordering::Acquire, |h| {
                ok(h).then_some(h + n)
            })
            .ok()?;
        Some(Held(Some((self.clone(), n))))
    }
}

/// One [`Peers::subscribe`] stream and its own byte budget.
type Watcher = (mpsc::Sender<Event>, Arc<Budget>);

/// The bytes one [`Event::Message`] holds of [`Config::event_bytes`], given back when it is
/// dropped. A clone holds none.
#[derive(Debug, Default)]
pub struct Held(Option<(Arc<Budget>, usize)>);

impl Clone for Held {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some((b, n)) = self.0.take() {
            b.held.fetch_sub(n, Ordering::AcqRel);
            b.freed.notify_waiters();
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
        /// This message's share of [`Config::event_bytes`].
        held: Held,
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
    /// The session runs on the BEP-708 v5 (hybrid) key schedule ([`Conn::pq`]).
    pq: bool,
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
    /// The name and version of the EIP-7636 `client` entry of this peer's node record, when
    /// discovery has seen one. Self-declared: it is never used for a decision.
    pub client: Option<crate::enr_client::ClientEntry>,
}

/// The most node ids whose client entry is kept.
pub const MAX_ENR_CLIENTS: usize = 4096;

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
    /// Operator bans by geth's 32-byte `enode.ID` (keccak of the node key), as `--peers-denylist`
    /// takes them. Same effect as `banned`; the two share [`MAX_BANS`].
    banned_hashes: std::collections::BTreeSet<B256>,
    /// When true, only static and trusted peers may start or keep a session.
    deny_unreserved: bool,
    /// Client entries of the node records discovery has seen, by node id (bounded).
    enr_clients: BTreeMap<PeerId, crate::enr_client::ClientEntry>,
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
    budget: Arc<Budget>,
    /// Extra listeners (history backfill), each with its own byte budget of
    /// [`Config::event_bytes`]. `try_send` only, so a slow watcher cannot stall the live
    /// follower.
    watchers: Arc<Mutex<Vec<Watcher>>>,
    handshakes: Arc<Semaphore>,
    dial_handshakes: Arc<Semaphore>,
    /// The live peer cap: starts at [`Config::max_peers`], `admin_setMaxPeers` changes it.
    max_peers: Arc<AtomicUsize>,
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

/// The inbound handshake pool size for `--maxpendpeers n`: 0 is [`MAX_HANDSHAKES`], and a
/// value above what a semaphore holds is cut to that.
pub fn inbound_handshakes(n: usize) -> usize {
    match n {
        0 => MAX_HANDSHAKES,
        n => n.min(Semaphore::MAX_PERMITS),
    }
}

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
            banned_hashes: std::collections::BTreeSet::new(),
            deny_unreserved: false,
            enr_clients: BTreeMap::new(),
        };
        let hello = LocalHello {
            name: cfg.name.clone(),
            // 101, 100, then public 72–66, then snap/1 and xpre/1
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
                .chain(cfg.profile_tag.map(crate::rlpx::profile_cap))
                .collect(),
        };
        let inbound = inbound_handshakes(cfg.max_handshakes);
        let peers = Self {
            key,
            id: peer_id(&key),
            handshakes: Arc::new(Semaphore::new(inbound)),
            dial_handshakes: Arc::new(Semaphore::new(DIAL_HANDSHAKES)),
            max_peers: Arc::new(AtomicUsize::new(cfg.max_peers)),
            budget: Arc::new(Budget {
                held: AtomicUsize::new(0),
                max: cfg.event_bytes,
                freed: Notify::new(),
            }),
            cfg: Arc::new(cfg),
            hello: Arc::new(hello),
            state: Arc::new(Mutex::new(state)),
            events,
            watchers: Arc::new(Mutex::new(Vec::new())),
            start: Instant::now(),
            refused: Arc::new(AtomicU64::new(0)),
            meter: Arc::new(meter::Meter::new(inbound)),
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

    /// Message body bytes held now of [`Config::event_bytes`].
    pub fn event_bytes(&self) -> usize {
        self.budget.held.load(Ordering::Acquire)
    }

    /// Peers dropped for a wrong hash at, or no answer about, a required block.
    pub fn required_refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// Peer traffic and connection lifecycle counters.
    pub fn meter(&self) -> meter::MeterSnapshot {
        let mut m = self.meter.snapshot();
        m.pending_handshakes = u64::try_from(self.pending_handshakes()).unwrap_or(u64::MAX);
        m
    }

    /// Inbound handshakes in progress now: the taken slots of the `--maxpendpeers` pool.
    /// Established peers and our own dials are not counted.
    pub fn pending_handshakes(&self) -> usize {
        inbound_handshakes(self.cfg.max_handshakes)
            .saturating_sub(self.handshakes.available_permits())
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

    /// Connected peers by negotiated RLPx transport, `(pq, legacy)`: pq is a BEP-708 v5 (hybrid)
    /// session, legacy a v4 one. Every session is legacy in a build without `rlpx-pq`.
    pub fn transport_counts(&self) -> (u64, u64) {
        let st = lock(&self.state);
        st.peers.values().fold(
            (0, 0),
            |(p, l), e| if e.pq { (p + 1, l) } else { (p, l + 1) },
        )
    }

    /// The eth version negotiated with `id`, while it is connected.
    pub fn eth_version(&self, id: &PeerId) -> Option<u64> {
        lock(&self.state).peers.get(id).map(|e| e.eth_version)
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
                client: st.enr_clients.get(id).cloned(),
            })
            .collect()
    }

    /// Records the client entry of the node record seen for `id`, or forgets it when the record has
    /// none (`None`). Returns the [`crate::enr_client::LABELS`] index when `id` had no entry before. At
    /// [`MAX_ENR_CLIENTS`] ids, those that are not connected are dropped first; if it is still full a new
    /// id is not kept.
    pub fn note_enr_client(
        &self,
        id: PeerId,
        entry: Option<crate::enr_client::ClientEntry>,
    ) -> Option<usize> {
        let mut st = lock(&self.state);
        let st = &mut *st;
        let Some(entry) = entry else {
            st.enr_clients.remove(&id);
            return None;
        };
        if !st.enr_clients.contains_key(&id) && st.enr_clients.len() >= MAX_ENR_CLIENTS {
            let connected = &st.peers;
            st.enr_clients.retain(|k, _| connected.contains_key(k));
            if st.enr_clients.len() >= MAX_ENR_CLIENTS {
                return None;
            }
        }
        let label = crate::enr_client::label(&entry.name);
        st.enr_clients.insert(id, entry).is_none().then_some(label)
    }

    /// The client entry last read from the node record of `id`.
    pub fn enr_client(&self, id: &PeerId) -> Option<crate::enr_client::ClientEntry> {
        lock(&self.state).enr_clients.get(id).cloned()
    }

    /// The remote IP address of the connected peer `id`, when the connection has one.
    pub fn remote_ip(&self, id: &PeerId) -> Option<std::net::IpAddr> {
        lock(&self.state)
            .peers
            .get(id)
            .and_then(|e| e.addr)
            .map(|a| a.ip())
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
        !st.banned.contains(id)
            && (st.banned_hashes.is_empty() || !st.banned_hashes.contains(&keccak256(id)))
            && st.allow.as_ref().is_none_or(|a| a.contains(id))
    }

    /// Bans node `id` and closes its session. `Ok(false)` when it was banned already; an
    /// error at [`MAX_BANS`].
    pub fn ban(&self, id: PeerId) -> Result<bool, String> {
        let mut st = lock(&self.state);
        if st.banned.contains(&id) {
            return Ok(false);
        }
        Self::ban_room(&st)?;
        st.banned.insert(id);
        Self::close_banned(&mut st, id);
        Ok(true)
    }

    /// Bans the node whose geth `enode.ID` (keccak of its key) is `h` and closes its session, as
    /// [`Self::ban`] does.
    pub fn ban_hash(&self, h: B256) -> Result<bool, String> {
        let mut st = lock(&self.state);
        if st.banned_hashes.contains(&h) {
            return Ok(false);
        }
        Self::ban_room(&st)?;
        st.banned_hashes.insert(h);
        if let Some(id) = st.peers.keys().find(|id| keccak256(id) == h).copied() {
            Self::close_banned(&mut st, id);
        }
        Ok(true)
    }

    fn ban_room(st: &State) -> Result<(), String> {
        if st.banned.len() + st.banned_hashes.len() >= MAX_BANS {
            return Err(format!("at most {MAX_BANS} banned nodes; unban one first"));
        }
        Ok(())
    }

    fn close_banned(st: &mut State, id: PeerId) {
        if let Some(e) = st.peers.remove(&id) {
            // a full queue drops `tx` right after, which ends the session too
            let _ = e.tx.try_send(Cmd::Close(DisconnectReason::UselessPeer));
        }
        st.gossip.remove_peer(&id);
    }

    /// Lifts the ban of `id`; true when it was banned. Its score and marks are as they were.
    pub fn unban(&self, id: &PeerId) -> bool {
        lock(&self.state).banned.remove(id)
    }

    /// The banned node ids, sorted.
    pub fn banned(&self) -> Vec<PeerId> {
        lock(&self.state).banned.iter().copied().collect()
    }

    /// Lifts the ban made by [`Self::ban_hash`]; true when `h` was banned.
    pub fn unban_hash(&self, h: &B256) -> bool {
        lock(&self.state).banned_hashes.remove(h)
    }

    /// The banned `enode.ID` hashes, sorted.
    pub fn banned_hashes(&self) -> Vec<B256> {
        lock(&self.state).banned_hashes.iter().copied().collect()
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

    /// The peer cap now in force.
    pub fn max_peers(&self) -> usize {
        self.max_peers.load(Ordering::Relaxed)
    }

    /// Sets the peer cap (not persisted). When it is below the connected count, the
    /// lowest-scored peers that are neither static nor trusted are closed with `TooManyPeers`
    /// until the count fits or only reserved peers are left. Returns how many were closed.
    pub fn set_max_peers(&self, n: usize) -> usize {
        self.max_peers.store(n, Ordering::Relaxed);
        let mut st = lock(&self.state);
        let mut cands: Vec<(f64, PeerId)> = st
            .peers
            .iter()
            .filter(|(id, _)| !Self::reserved(&st, id))
            .map(|(id, e)| (e.inclusion, *id))
            .collect();
        cands.sort_by(|a, b| a.0.total_cmp(&b.0));
        let excess = st.peers.len().saturating_sub(n);
        let mut closed = 0;
        for (_, id) in cands.into_iter().take(excess) {
            if let Some(e) = st.peers.remove(&id) {
                let _ = e.tx.try_send(Cmd::Close(DisconnectReason::TooManyPeers));
                st.gossip.remove_peer(&id);
                closed += 1;
            }
        }
        closed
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
        Some(self.cfg.fork_schedule.id(self.cfg.genesis, n, t))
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
            .validate(self.cfg.genesis, n, time, t)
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
        let max_in = max_inbound(self.max_peers(), self.cfg.dial_ratio);
        let id = dropper::pick(&cands, Instant::now(), self.max_peers(), max_in, r)?;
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
                let max_in = max_inbound(self.max_peers(), self.cfg.dial_ratio);
                let mut adm = admit(
                    &st.trust,
                    banned,
                    &connected,
                    self.max_peers(),
                    max_in,
                    &id,
                    inbound,
                );
                // full: a peer that has trailed our head for a long time gives up its slot. An
                // inbound candidate takes only an inbound slot, so the dial share stays.
                if adm == Admission::Reject(DisconnectReason::TooManyPeers)
                    && self.cfg.ethereum_rules
                    && connected.len() >= self.max_peers()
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
                            let pq = conn.pq;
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
                                    pq,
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
                .validate(self.cfg.genesis, head_number, head_time, id)
                .map_err(StatusError::from)
        };
        let ours_fork = || {
            self.cfg
                .fork_schedule
                .id(self.cfg.genesis, head_number, head_time)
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
    ///
    /// The stream holds at most [`Config::event_queue`] events and at most
    /// [`Config::event_bytes`] message body bytes ([`EVENT_BYTES`] by default), counted apart from
    /// the main event path. A message that would pass the byte bound is skipped for this stream
    /// only, and the stream stays open; a full event queue closes the stream. As on the main path,
    /// BFT messages (size-capped by the BFT gossip) and `Connected` / `Disconnected` count 0 bytes.
    pub fn subscribe(&self) -> mpsc::Receiver<Event> {
        let cap = self.cfg.event_queue.max(1);
        let (tx, rx) = mpsc::channel(cap);
        let budget = Arc::new(Budget {
            held: AtomicUsize::new(0),
            max: self.cfg.event_bytes,
            freed: Notify::new(),
        });
        self.watchers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((tx, budget));
        rx
    }

    /// Copy `ev` to every watcher; `bytes` is its message body size (0 for other events). Never
    /// waits.
    fn fanout(&self, ev: &Event, bytes: usize) {
        self.watchers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(tx, budget)| {
                if tx.is_closed() {
                    return false;
                }
                let ev = match ev {
                    Event::Message { peer, msg, .. } => match budget.charge_strict(bytes) {
                        Some(held) => Event::Message {
                            peer: *peer,
                            msg: msg.clone(),
                            held,
                        },
                        // past this watcher's byte budget: skipped, the watcher stays
                        None => return true,
                    },
                    ev => ev.clone(),
                };
                tx.try_send(ev).is_ok()
            });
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

    /// Send our own BFT message again to every peer, also those that have it: the retry of a round that did not
    /// advance (ADR-010 section 16). Returns the peers reached.
    pub fn resend_bft(&self, msg: &BftMessage) -> usize {
        let mut st = lock(&self.state);
        let (hash, to) = st.gossip.resend(msg);
        self.send_bft(&mut st, &to, &hash, msg, true)
    }

    /// After verifying a BFT message received from `from`: send it to the others, once each.
    pub fn relay_bft(&self, msg: &BftMessage, from: &PeerId) -> usize {
        let mut st = lock(&self.state);
        let hash = keccak256(msg.encode_body());
        let to = st.gossip.targets(&hash, Some(from));
        self.send_bft(&mut st, &to, &hash, msg, false)
    }

    /// A BFT message the application could not judge yet (no masternode set for its epoch, consensus not
    /// seeded): it is neither relayed nor kept as seen, so a later copy is delivered again, at most
    /// `MAX_FORGETS` times per message (`Gossip::forget`).
    pub fn forget_bft(&self, msg: &BftMessage) {
        let hash = keccak256(msg.encode_body());
        lock(&self.state).gossip.forget(&hash);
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
        self.close_all(true).await
    }

    /// Close every live session with `Quitting`, without marking the pool permanently shut down.
    /// Used by `admin_stopNetwork` so a later start can accept and dial again.
    pub async fn disconnect_all(&self) -> ShutdownReport {
        self.close_all(false).await
    }

    async fn close_all(&self, mark_closed: bool) -> ShutdownReport {
        let entries = {
            let mut st = lock(&self.state);
            if mark_closed {
                st.closed = true;
            }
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
    /// No row in the ADR; 64 pending responses, reject and score. A snap/xpre answer that matches
    /// no request we sent ([`Asked`]) is dropped.
    Response,
    /// Q5: 128, reject, no score.
    Tx,
}

/// Byte budgets of one peer's queues: count caps alone let 64 responses of `MAX_MESSAGE`
/// pin 640 MiB. Each class has its own, so load in one never refuses another; past it a message
/// is refused as by a full queue of its class. BFT messages are a few KiB and stay count-bound.
/// Responses: our snap client asks 2 MiB with one request in flight (`xone-snap` `client.rs`
/// `request_bytes`), eth answers stop near 2 MiB (`xone-node` `chain.rs` `SOFT_LIMIT`).
const RESPONSE_BYTES: usize = 32 << 20;
/// Requests are hash or path lists: at most 1024 bodies or receipts served (`chain.rs`
/// `MAX_SERVE`), 4096 snap items (`xone-snap` `MAX_REQUEST_ITEMS`), about 135 KiB, eight queued.
const REQUEST_BYTES: usize = 2 << 20;
/// A full-size `NewBlock` and room for another.
const BLOCK_BYTES: usize = 2 * codes::MAX_MESSAGE;
/// Broadcasts fill about 100 KiB (`xone-builder` `MAX_TX_PACKET_SIZE`), pooled answers 2 MiB
/// (`SOFT_LIMIT`): the 128 slots of broadcasts, or several answers.
const TX_BYTES: usize = 16 << 20;

/// A count-bound queue that also holds at most `max` body bytes.
struct ByteQueue {
    q: BoundedQueue<(usize, Message)>,
    held: usize,
    max: usize,
    policy: Overflow,
}

impl ByteQueue {
    fn new(cap: usize, policy: Overflow, max: usize) -> Self {
        Self {
            q: BoundedQueue::new(cap, policy),
            held: 0,
            max,
            policy,
        }
    }

    fn push(&mut self, m: Message, size: usize) -> Push<Message> {
        // one message larger than the whole budget is dropped, never a disconnect
        if size > self.max {
            return Push::Rejected(m);
        }
        if self.held.saturating_add(size) > self.max {
            return match self.policy {
                Overflow::DisconnectPeer => Push::Disconnect(m),
                _ => Push::Rejected(m),
            };
        }
        match self.q.push((size, m)) {
            Push::Accepted => {
                self.held += size;
                Push::Accepted
            }
            Push::Evicted((n, old)) => {
                self.held = self.held + size - n;
                Push::Evicted(old)
            }
            Push::Rejected((_, m)) => Push::Rejected(m),
            Push::Disconnect((_, m)) => Push::Disconnect(m),
            Push::Full((_, m)) => Push::Full(m),
        }
    }

    fn pop(&mut self) -> Option<Message> {
        let (n, m) = self.q.pop()?;
        self.held -= n;
        Some(m)
    }

    fn front_size(&self) -> Option<usize> {
        self.q.front().map(|(n, _)| *n)
    }
}

struct Queues {
    bft: BoundedQueue<Message>,
    block: ByteQueue,
    request: ByteQueue,
    response: ByteQueue,
    tx: ByteQueue,
    /// The snap/xpre requests whose answers `response` takes.
    asked: Asked,
}

impl Queues {
    fn new() -> Self {
        Self {
            bft: BoundedQueue::new(256, Overflow::DropOldest),
            block: ByteQueue::new(16, Overflow::Reject, BLOCK_BYTES),
            request: ByteQueue::new(8, Overflow::DisconnectPeer, REQUEST_BYTES),
            response: ByteQueue::new(64, Overflow::Reject, RESPONSE_BYTES),
            tx: ByteQueue::new(128, Overflow::Reject, TX_BYTES),
            asked: Asked::default(),
        }
    }

    /// Queue `m`, whose wire body is `size` bytes.
    fn push(&mut self, c: Class, m: Message, size: usize) -> Push<Message> {
        match c {
            Class::Bft => return self.bft.push(m),
            Class::Block => &mut self.block,
            Class::Request => &mut self.request,
            Class::Response => &mut self.response,
            Class::Tx => &mut self.tx,
        }
        .push(m, size)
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

    /// The body size of the message [`Self::pop`] returns; BFT messages count none.
    fn next_size(&self) -> Option<usize> {
        if !self.bft.is_empty() {
            return Some(0);
        }
        self.block
            .front_size()
            .or_else(|| self.request.front_size())
            .or_else(|| self.response.front_size())
            .or_else(|| self.tx.front_size())
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.next_size().is_none()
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
        | Message::GetCells { .. }
        | Message::GetCellsIndexed { .. } => Class::Request,
        Message::BlockHeaders { .. }
        | Message::BlockBodies { .. }
        | Message::Receipts { .. }
        | Message::BlockAccessLists { .. }
        | Message::Cells { .. }
        | Message::CellsIndexed { .. } => Class::Response,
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

/// How long a snap/xpre request we sent may take: the longest wait of our clients, `xone-node`
/// `snapsync.rs` `SNAP_TIMEOUT` (the `xone-snap` scheduler gives up at `rate.rs` `MAX_TIMEOUT`).
const ASKED_TIMEOUT: Duration = Duration::from_secs(120);
/// Requests remembered per session; past it the oldest is forgotten. Our clients keep one in
/// flight per peer.
const ASKED_MAX: usize = 64;

/// The snap/xpre requests this node sent on one session: capability, answer code, request id
/// and deadline.
#[derive(Default)]
struct Asked(std::collections::VecDeque<(Sub, u64, u64, Instant)>);

impl Asked {
    /// Request `code` is answered by `code + 1` in snap/1, snap/2 and xpre/1 (`xone-snap`
    /// `codec.rs` and `preimage.rs` code tables).
    fn sent(&mut self, sub: Sub, code: u64, id: u64, now: Instant) {
        if self.0.len() == ASKED_MAX {
            self.0.pop_front();
        }
        self.0.push_back((sub, code + 1, id, now + ASKED_TIMEOUT));
    }

    /// Takes the request answered by `code` with `id`; true if it was in time.
    fn answer(&mut self, sub: Sub, code: u64, id: u64, now: Instant) -> bool {
        let Some(i) = self
            .0
            .iter()
            .position(|a| (a.0, a.1, a.2) == (sub, code, id))
        else {
            return false;
        };
        self.0.remove(i).is_some_and(|a| now <= a.3)
    }
}

/// The request id of a snap/xpre message: the first item of its list.
fn sub_id(body: &[u8]) -> Option<u64> {
    let mut b = body;
    alloy_rlp::Header::decode(&mut b).ok().filter(|h| h.list)?;
    u64::decode(&mut b).ok()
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

    /// Queue `msg`, decoded from a wire body of `size` bytes.
    fn enqueue(
        &self,
        id: &PeerId,
        q: &mut Queues,
        msg: Message,
        size: usize,
    ) -> Result<(), DisconnectReason> {
        let Some(c) = class(&msg) else { return Ok(()) };
        match q.push(c, msg, size) {
            Push::Accepted => Ok(()),
            Push::Evicted(_) | Push::Full(_) => {
                self.meter.in_full();
                Ok(())
            }
            Push::Rejected(m) if c == Class::Response => {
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
            if !sub.is_request(code - base) {
                let Some(id) = sub_id(body) else {
                    return self.offend(&s.id, Offence::Malformed);
                };
                // unmatched or late: not scored, a forgotten request looks the same (geth logs it)
                if !q.asked.answer(*sub, code - base, id, Instant::now()) {
                    tracing::debug!(target: "xone_net::peer", "peer {}: {sub:?} answer {} id {id} is not for an open request", short(&s.id), code - base);
                    return Ok(());
                }
            }
            let msg = Message::Sub {
                sub: *sub,
                code: code - base,
                body: body.to_vec().into(),
            };
            return self.enqueue(&s.id, q, msg, body.len());
        }
        if codes::is_bft(code) {
            // Strict decode, size cap and dedup: malformed and oversized BFT messages are scored
            // and dropped (geth drops them silently), the session goes on until the threshold.
            let r = lock(&self.state).gossip.receive(&s.id, code, body);
            return match r {
                Receive::Accepted { msg, .. } | Receive::Repeat { msg, .. } => {
                    self.enqueue(&s.id, q, Message::Bft(msg), body.len())
                }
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
                self.enqueue(&s.id, q, msg, body.len())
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
    p.fanout(&ev, 0);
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
        let freed = p.budget.freed.notified();
        let next = q.next_size();
        let fits = next.is_some_and(|n| p.budget.fits(p.event_bytes(), n));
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
                        if let Some(id) = sub_id(&body).filter(|_| sub.is_request(code)) {
                            q.asked.sent(sub, code, id, Instant::now());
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
            permit = p.events.reserve(), if fits => match permit {
                Ok(permit) => {
                    if let Some((n, held)) = next.and_then(|n| Some((n, p.budget.charge(n)?))) {
                        if let Some(msg) = q.pop() {
                            let ev = Event::Message { peer: s.id, msg, held };
                            p.fanout(&ev, n);
                            permit.send(ev);
                        }
                    }
                }
                Err(_) => break (DisconnectReason::Quitting, false),
            },
            _ = freed, if next.is_some() && !fits => {}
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
        p.fanout(&Event::Disconnected { peer: s.id }, 0);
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
        let k = SecretKey::from_secret_bytes([7u8; 32]).expect("key");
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

    fn session(id: PeerId) -> Session {
        Session {
            id,
            seq: 0,
            version: 100,
            nested_cells: false,
            inbound: true,
            rank: 0,
            head: B256::ZERO,
        }
    }

    /// A snap answer `[id, bytes]` of about `len` bytes.
    fn answer(id: u64, len: usize) -> Vec<u8> {
        use alloy_rlp::Encodable;
        let pad = vec![0u8; len];
        let mut b = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: id.length() + pad.as_slice().length(),
        }
        .encode(&mut b);
        id.encode(&mut b);
        pad.as_slice().encode(&mut b);
        b
    }

    /// Snap answers are held by bytes, not only by count. 64 bodies of 1 MiB fit the
    /// 64-slot response queue; at most 32 MiB of them may stay queued, popping frees it, and a
    /// full response budget does not refuse the peer's requests.
    #[test]
    fn inbound_queues_hold_bytes_not_only_messages() {
        const BUDGET: usize = 32 << 20;
        let p = peers();
        let s = session(pid(3));
        let subs = [(Sub::Snap, 0x20)];
        let body = answer(7, 1 << 20);
        let mut q = Queues::new();
        let drain = |q: &mut Queues| {
            let mut held = 0;
            while let Some(m) = q.pop() {
                if let Message::Sub { code: 1, body, .. } = m {
                    held += body.len();
                }
            }
            held
        };
        for _ in 0..64 {
            q.asked.sent(Sub::Snap, 0, 7, Instant::now());
            // AccountRange (snap code 1); past the score threshold Err is fine
            let _ = p.on_message(&s, &subs, 0x21, &body, &mut q, &mut None);
        }
        // GetAccountRange (snap code 0), small: its own queue still takes it
        let r = p.on_message(&s, &subs, 0x20, &[0u8; 64], &mut q, &mut None);
        assert!(r.is_ok(), "full responses refuse a small request: {r:?}");
        let held = drain(&mut q);
        assert!(
            held <= BUDGET,
            "one peer's response queue holds {} MiB",
            held >> 20
        );
        assert!(
            held >= BUDGET - body.len(),
            "the budget admits up to {BUDGET} bytes, got {held}"
        );
        q.asked.sent(Sub::Snap, 0, 7, Instant::now());
        let _ = p.on_message(&s, &subs, 0x21, &body, &mut q, &mut None);
        assert_eq!(drain(&mut q), body.len(), "popping frees the budget");
        // an idle peer's single request larger than the request budget is dropped, not a disconnect
        let (s, mut q) = (session(pid(4)), Queues::new());
        let r = p.on_message(&s, &subs, 0x20, &vec![0u8; 3 << 20], &mut q, &mut None);
        assert!(
            r.is_ok(),
            "one oversized request ends an idle session: {r:?}"
        );
        assert!(q.is_empty(), "an oversized request is not queued");
    }

    /// A snap answer we never asked for is dropped before it is queued and is not scored:
    /// past eviction from `Asked` a late answer looks the same.
    #[test]
    fn unsolicited_snap_answer_is_dropped_without_offence() {
        let p = peers();
        let s = session(pid(5));
        let subs = [(Sub::Snap, 0x20), (Sub::Xpre, 0x28)];
        let mut q = Queues::new();
        // asked on snap, answered on xpre: still not ours
        q.asked.sent(Sub::Snap, 0, 1, Instant::now());
        let r = p.on_message(&s, &subs, 0x29, &answer(1, 64), &mut q, &mut None);
        assert!(r.is_ok(), "{r:?}");
        for id in 2..10 {
            let r = p.on_message(&s, &subs, 0x21, &answer(id, 64), &mut q, &mut None);
            assert!(r.is_ok(), "an unsolicited answer is an offence: {r:?}");
        }
        assert!(q.is_empty(), "an unsolicited AccountRange is queued");
        // 75 points of our own stay below the threshold only if the answers added none
        for _ in 0..3 {
            assert!(
                p.offend(&s.id, Offence::Invalid).is_ok(),
                "the peer was scored"
            );
        }
    }

    /// An answer with the id of a request but another code is dropped and leaves the
    /// request open for its own answer.
    #[test]
    fn wrong_code_answer_leaves_the_request_open() {
        let p = peers();
        let s = session(pid(7));
        let subs = [(Sub::Snap, 0x20)];
        let mut q = Queues::new();
        q.asked.sent(Sub::Snap, 0, 4, Instant::now());
        // StorageRanges (code 3) for a GetAccountRange
        let r = p.on_message(&s, &subs, 0x23, &answer(4, 64), &mut q, &mut None);
        assert!(r.is_ok(), "{r:?}");
        assert!(q.is_empty(), "a StorageRanges answers a GetAccountRange");
        let r = p.on_message(&s, &subs, 0x21, &answer(4, 64), &mut q, &mut None);
        assert!(r.is_ok(), "{r:?}");
        assert!(matches!(
            q.pop(),
            Some(Message::Sub {
                sub: Sub::Snap,
                code: 1,
                ..
            })
        ));
    }

    /// The answer to a request we sent reaches the application once; a second copy is
    /// dropped.
    #[test]
    fn solicited_snap_and_xpre_answers_are_delivered() {
        let p = peers();
        let s = session(pid(6));
        let subs = [(Sub::Snap, 0x20), (Sub::Xpre, 0x28)];
        let mut q = Queues::new();
        q.asked.sent(Sub::Snap, 0, 9, Instant::now());
        q.asked.sent(Sub::Xpre, 0, 9, Instant::now());
        for code in [0x21, 0x29] {
            let r = p.on_message(&s, &subs, code, &answer(9, 64), &mut q, &mut None);
            assert!(r.is_ok(), "{r:?}");
        }
        assert!(matches!(
            q.pop(),
            Some(Message::Sub {
                sub: Sub::Snap,
                code: 1,
                ..
            })
        ));
        assert!(matches!(
            q.pop(),
            Some(Message::Sub {
                sub: Sub::Xpre,
                code: 1,
                ..
            })
        ));
        let _ = p.on_message(&s, &subs, 0x21, &answer(9, 64), &mut q, &mut None);
        assert!(q.is_empty(), "a repeated answer is queued");
    }

    /// An answer after `ASKED_TIMEOUT` is dropped and does not score the peer.
    #[tokio::test(start_paused = true)]
    async fn late_snap_answer_is_dropped_without_offence() {
        let p = peers();
        let s = session(pid(8));
        let subs = [(Sub::Snap, 0x20)];
        let mut q = Queues::new();
        for id in 0..8 {
            q.asked.sent(Sub::Snap, 0, id, Instant::now());
        }
        tokio::time::advance(ASKED_TIMEOUT + Duration::from_secs(1)).await;
        for id in 0..8 {
            let r = p.on_message(&s, &subs, 0x21, &answer(id, 64), &mut q, &mut None);
            assert!(r.is_ok(), "a late answer is an offence: {r:?}");
        }
        assert!(q.is_empty(), "a late answer is queued");
        assert!(
            q.asked.0.is_empty(),
            "a late answer leaves its request open"
        );
    }

    /// A dropped event gives its bytes back and wakes the waiting sessions; a clone holds
    /// none; one message larger than the budget passes when nothing else is held.
    #[tokio::test]
    async fn event_budget_returns_bytes_on_drop() {
        let b = Arc::new(Budget {
            held: AtomicUsize::new(0),
            max: 10,
            freed: Notify::new(),
        });
        let held = |b: &Budget| b.held.load(Ordering::Acquire);
        let big = b.charge(25).expect("a large message alone is refused");
        assert!(b.charge(1).is_none(), "charged past the budget");
        drop(big.clone());
        assert_eq!(held(&b), 25, "a clone gave bytes back");
        let freed = b.freed.notified();
        drop(big);
        timeout(Duration::from_secs(1), freed)
            .await
            .expect("a release wakes no waiter");
        let (x, y) = (
            b.charge(6).expect("6 of 10"),
            b.charge(4).expect("10 of 10"),
        );
        assert!(b.charge(1).is_none(), "charged past the budget");
        assert!(b.charge(0).is_some(), "a BFT message waits on the budget");
        drop((x, y));
        assert_eq!(held(&b), 0, "bytes leaked");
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
