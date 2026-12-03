//! The `net` service: `xone_net::Peers` on the node's runtime with the TCP accept loop, a redial loop
//! per static, trusted or boot peer, and the discv4 UDP loop (ping, pong and findnode to seed the
//! table, then dial what it finds). The per-peer queues of ADR-007 are those of `Peers`.

use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU16, Ordering},
        Arc, Mutex, PoisonError, RwLock,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use alloy_primitives::{B256, B512};
use discv5::{ConfigBuilder, Discv5, Event, ListenConfig};
use enr::CombinedKey;
use secp256k1::SecretKey;
use serde::Deserialize;
use tokio::{
    net::{TcpListener, UdpSocket},
    runtime::{Handle, Runtime},
    task::JoinHandle,
    time::{interval, sleep},
};
use xone_net::{
    discv4::Discv4,
    peers::{Config as PeersConfig, Peers},
    rlpx::{DisconnectReason, PeerId},
};

use super::peerfile::{PeerFile, SAVE_EVERY_SECS};
use crate::{
    config::Config,
    enode::{read_peer_file, Enode},
    lifecycle::{Service, ServiceError},
};

/// The enrtree URLs to resolve. An explicit `--discovery.dns` list wins; `none` turns
/// DNS discovery off. With no list, discovery on and peers allowed, an Ethereum network uses
/// the geth default ethdisco tree; the XDC networks and custom chains have none.
fn dns_urls(p2p: &crate::config::P2p, network_id: u64, genesis: B256) -> Vec<String> {
    if p2p.discovery_dns.iter().any(|u| u == "none") {
        return vec![];
    }
    if !p2p.discovery_dns.is_empty() {
        return p2p.discovery_dns.clone();
    }
    if p2p.discovery_off() || p2p.max_peers == 0 {
        return vec![];
    }
    crate::bootnodes::dns_trees(network_id, genesis)
}

/// discv5 is on when asked for, and by default on an Ethereum network with discovery and peers
/// allowed (geth does the same with its V5 boot nodes); XDC and custom chains stay discv4 only.
fn discv5_on(p2p: &crate::config::P2p, network_id: u64, genesis: B256) -> bool {
    p2p.discv5
        || (!p2p.discovery_off()
            && p2p.max_peers > 0
            && (!p2p.discv4
                || p2p.bootnodes.iter().any(|b| b.starts_with("enr:"))
                || !crate::bootnodes::v5_enrs(network_id, genesis).is_empty()))
}

/// A `--bootnodes` entry: an `enode://` URL, or an `enr:` record that seeds discv5 and is
/// dialled at its TCP address. A record without a TCP address only seeds discv5.
fn parse_boot(b: &str) -> Result<(Option<Enode>, Option<discv5::Enr>), String> {
    if !b.starts_with("enr:") {
        return Ok((
            Some(
                b.parse::<Enode>()
                    .map_err(|e| format!("--bootnodes: {e}"))?,
            ),
            None,
        ));
    }
    let enr: discv5::Enr = b
        .parse()
        .map_err(|e| format!("--bootnodes: not a valid enr: record: {e}"))?;
    let enode = v5_dial_target(&enr, |_| true).map(|(id, addr)| Enode {
        id: alloy_primitives::hex::encode(id),
        host: addr.ip().to_string(),
        port: addr.port(),
        discport: enr.udp4().or(enr.udp6()).filter(|u| *u != addr.port()),
    });
    Ok((enode, Some(enr)))
}

/// The TCP listener, the discovery socket (None with `--nodiscover`) and the advertised enode of
/// the p2p config. The enode host is the `--nat extip:` address, else a non-wildcard `--p2p.addr`,
/// else 127.0.0.1; it carries `discport` when discovery is on another port (geth `urlv4.go`).
fn endpoints(
    p2p: &crate::config::P2p,
    loopback: bool,
    id_hex: &str,
) -> Result<(SocketAddr, Option<SocketAddr>, Enode), String> {
    let configured = p2p
        .addr
        .as_deref()
        .map(|a| {
            a.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .map_err(|e| format!("--p2p.addr {a}: {e}"))
        })
        .transpose()?;
    let ip: IpAddr = match configured {
        Some(ip) => ip,
        None if loopback => [127, 0, 0, 1].into(),
        None => [0, 0, 0, 0].into(),
    };
    let listen = SocketAddr::new(ip, p2p.port);
    let disc_port = p2p.discovery_port.unwrap_or(p2p.port);
    let udp = (!p2p.discovery_off()).then(|| SocketAddr::new(ip, disc_port));
    let extip = p2p.nat.as_deref().and_then(|n| n.strip_prefix("extip:"));
    let host = match (extip, configured) {
        (Some(x), _) => x
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .map_err(|e| format!("--nat extip:{x}: {e}"))?
            .to_string(),
        (None, Some(ip)) if !ip.is_unspecified() => ip.to_string(),
        (None, _) => "127.0.0.1".to_owned(),
    };
    let enode = Enode {
        id: id_hex.to_owned(),
        host,
        port: p2p.port,
        discport: udp.filter(|u| u.port() != p2p.port).map(|u| u.port()),
    };
    Ok((listen, udp, enode))
}

type SharedPeerFile = Option<Arc<Mutex<PeerFile>>>;
/// discv4 bucket members: `(node, last pong in Unix ms, unanswered revalidation pings)`.
pub type DiscTable = Arc<Mutex<Vec<Vec<(xone_net::discv4::Node, u64, u8)>>>>;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Records a completed outbound handshake in the peer table.
fn remember(pf: &SharedPeerFile, peers: &Peers, id: PeerId, addr: SocketAddr) {
    if let Some(pf) = pf {
        // the handshake is done: the Hello says whether the peer serves snap
        let snap = peers
            .snapshot()
            .iter()
            .any(|s| s.id == id && s.snap_version > 0);
        let e = Enode {
            id: alloy_primitives::hex::encode(id),
            host: addr.ip().to_string(),
            port: addr.port(),
            discport: None,
        };
        pf.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record_snap(&e, unix_now(), snap);
    }
}

fn save(pf: &SharedPeerFile) {
    if let Some(pf) = pf {
        let mut g = pf.lock().unwrap_or_else(PoisonError::into_inner);
        if let Err(e) = g.save(unix_now()) {
            eprintln!("net: peer table not written: {e}");
        }
    }
}

/// The node's p2p identity: `<datadir>/nodekey` (hex), created on first start with mode 0600
/// ([`crate::p2p::write_key`]). Only a missing or empty file (a crash before the key was written
/// never held an identity) makes a new key: any other read error, a mode wider than 0600, or a
/// key that does not parse is an error and leaves the file as it is.
pub fn load_or_create_key(datadir: &Path) -> Result<SecretKey, String> {
    let path = datadir.join("nodekey");
    match std::fs::metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Ok(m) if m.is_file() && m.len() == 0 => {
            eprintln!("WARN {}: empty node key, making a new one", path.display());
            std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        _ => {
            return crate::p2p::read_key(&path)
                .map_err(|e| format!("{e} (the node key is not replaced; fix or remove the file)"))
        }
    }
    let key = loop {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|e| e.to_string())?;
        if let Ok(k) = SecretKey::from_slice(&b) {
            break k;
        }
    };
    create_private_dir(datadir).map_err(|e| format!("{}: {e}", datadir.display()))?;
    match crate::p2p::write_key(&path, &key) {
        Ok(()) => Ok(key),
        // another starter linked its key first: use that one
        Err(e) => crate::p2p::read_key(&path).map_err(|_| e),
    }
}

/// Creates `dir` and any missing parents with mode 0700 on unix, so a datadir created
/// for the node key is not listable by other local users. Existing directories keep
/// their mode.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        b.mode(0o700);
    }
    b.create(dir)
}

/// `--nat`: how the advertised address is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nat {
    /// `none`: the listen address (loopback when unspecified), never changed.
    None,
    /// `any` and the default: UPnP, then NAT-PMP, then the IP that at least 3 bonded
    /// discovery peers report in their pongs.
    Auto,
    /// `extip:<IP>`: this IP, never changed.
    ExtIp(IpAddr),
    /// `upnp`: UPnP IGD only; the pong tracker is not used.
    Upnp,
    /// `pmp` or `pmp:<IP>`: NAT-PMP only, optionally to a given gateway.
    Pmp { gateway: Option<IpAddr> },
}

/// The NAT mode a start uses. `--p2p.onlynet proxy` without `--nat` maps no router port
/// and asks no gateway for the public address (Bitcoin Core turns UPnP and NAT-PMP off with a
/// proxy); an explicit `--nat` is kept.
pub fn nat_for(p2p: &crate::config::P2p) -> Result<Nat, String> {
    if p2p.nat.is_none() && p2p.onlynet == "proxy" {
        return Ok(Nat::None);
    }
    parse_nat(p2p.nat.as_deref())
}

/// Parses `--nat`; an unknown value stops the start with an error naming the accepted values.
pub fn parse_nat(v: Option<&str>) -> Result<Nat, String> {
    match v.map(str::trim) {
        None | Some("" | "any") => Ok(Nat::Auto),
        Some("none") => Ok(Nat::None),
        Some("upnp") => Ok(Nat::Upnp),
        Some("pmp") => Ok(Nat::Pmp { gateway: None }),
        Some(x) if x.starts_with("extip:") => x
            .trim_start_matches("extip:")
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .map(Nat::ExtIp)
            .map_err(|_| format!("--nat {x}: not an IP address")),
        Some(x) if x.starts_with("pmp:") => x
            .trim_start_matches("pmp:")
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .map(|ip| Nat::Pmp { gateway: Some(ip) })
            .map_err(|_| format!("--nat {x}: not an IP address")),
        Some(x) => Err(format!(
            "--nat {x}: unknown value; use any, none, extip:<IP>, upnp or pmp"
        )),
    }
}

/// Configuration kept on the handle so `admin_startNetwork` can rebuild listeners.
#[derive(Clone)]
struct NetBind {
    key: SecretKey,
    listen: SocketAddr,
    udp: Option<SocketAddr>,
    targets: Vec<(Enode, bool)>,
    boots: Vec<Enode>,
    max_peers: usize,
    restrict: Option<xone_net::netrestrict::NetRestrict>,
    nat: Nat,
    advertised: Enode,
    discovery_dns: Vec<String>,
    standard_ping: bool,
    discv5: bool,
    /// `--discovery.v4`; false sends and answers no discv4 packet.
    discv4: bool,
    v5_boots: Vec<discv5::Enr>,
}

/// What the other services use of the net service.
#[derive(Clone)]
pub struct NetHandle {
    pub peers: Peers,
    pub id: PeerId,
    /// The advertised enode URL; `--nat any` updates its IP from the discovery pongs.
    pub enode: Arc<std::sync::RwLock<String>>,
    /// Our signed discv4 ENR in text form (`enr:…`), refreshed each discovery tick; empty while
    /// discovery is off (`admin_nodeInfo.enr`).
    pub enr: Arc<std::sync::RwLock<String>>,
    pub listen: String,
    pub name: String,
    pub network_id: u64,
    pub genesis: B256,
    rt: Handle,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    /// The persistent peer table (`peerfile.rs`); None with `--peers.nopersist`.
    peer_file: SharedPeerFile,
    /// One redial job per peer identity: the endpoint it dials and its task.
    dials: Arc<Mutex<Dials>>,
    /// False with `--maxpeers 0`: no listener, no discovery and no dials, at start or
    /// through `admin_addPeer`.
    networking: bool,
    /// Bound TCP port after `start`, 0 when networking is off or not yet listening.
    pub listener_port: std::sync::Arc<AtomicU16>,
    /// Bound UDP discovery port after `start`, 0 when discovery is off.
    pub discovery_port: std::sync::Arc<AtomicU16>,
    /// The discv4 table buckets as of the last discovery tick (`debug_discoveryV4Table`).
    pub disc_table: DiscTable,
    /// Shared with discv4 so `perm_*` and SIGHUP apply without a restart.
    disc_allow: Arc<RwLock<Option<HashSet<PeerId>>>>,
    /// File-backed allowlist; `None` when `--permissions.nodes` was not set.
    allow: Option<Arc<AllowCtl>>,
    /// Listener, discovery and dial configuration for a runtime start.
    bind: Arc<NetBind>,
    /// `admin_stopNetwork` has paused peer networking; the process and RPC stay up.
    paused: Arc<AtomicBool>,
    /// Held across `admin_stopNetwork` and `admin_startNetwork`, so two calls cannot overlap.
    /// It keeps the redial endpoints the stop cancelled (`admin_addPeer` ones included); the
    /// start dials them again.
    lifecycle: Arc<Mutex<Vec<Enode>>>,
    /// A snap sync is waiting for its first snap/1 peer: discovery dials more nodes per tick
    /// and frees the slots of outbound peers that only offer eth.
    pub want_snap: Arc<AtomicBool>,
}

type Dials = HashMap<PeerId, (Enode, JoinHandle<()>)>;

const NETWORKING_DISABLED: &str = "networking is disabled (--maxpeers 0)";
const NETWORKING_PAUSED: &str = "networking is paused";

/// At most this many peers are redialled; `admin_addPeer` beyond it is refused.
const MAX_DIALS: usize = 1024;
/// `--discovery.dns` endpoints dialled once per pass (every 600 s), and at once. They are
/// not redial jobs: a large tree cannot fill [`MAX_DIALS`] or keep dialling nodes that are gone.
const DNS_DIALS_PER_PASS: usize = 64;
const DNS_DIAL_CONCURRENCY: usize = 16;

/// The endpoints one DNS pass dials: not connected, at most `free` (the open peer slots)
/// and [`DNS_DIALS_PER_PASS`], from an offset that moves each pass so a large tree is covered
/// over several passes.
fn dns_pick(eps: &[Enode], connected: &[PeerId], free: usize, pass: usize) -> Vec<Enode> {
    let want = free.min(DNS_DIALS_PER_PASS);
    if eps.is_empty() || want == 0 {
        return Vec::new();
    }
    let start = pass.wrapping_mul(DNS_DIALS_PER_PASS) % eps.len();
    eps.iter()
        .cycle()
        .skip(start)
        .take(eps.len())
        .filter(|e| peer_id(e).is_ok_and(|id| !connected.contains(&id)))
        .take(want)
        .cloned()
        .collect()
}
/// Redial backoff: from the first to the last delay, doubling after each failed round, with up to
/// a quarter of jitter so that peers dropped together do not come back in step.
const DIAL_FIRST: Duration = Duration::from_secs(5);
const DIAL_LAST: Duration = Duration::from_secs(300);

/// The delay after `fails` failed rounds, `jitter` in 0..=255 scaling up to +25 %.
fn dial_backoff(fails: u32, jitter: u8) -> Duration {
    let base = DIAL_FIRST
        .saturating_mul(1u32 << fails.min(16))
        .min(DIAL_LAST);
    base + base / 4 * u32::from(jitter) / 255
}

/// The longest redial sleep while a snap sync waits for a snap/1 peer.
const DIAL_HUNT: Duration = Duration::from_secs(1);

/// Sleeps `d`; while a snap sync waits for a snap/1 peer the sleep ends after [`DIAL_HUNT`] at most:
/// a boot node that serves snap and answered `TooManyPeers` (its inbound slots are full of peers that
/// dial it all the time) is asked again as soon as a slot may be free, not after minutes of backoff
/// (the boot node connected 3 minutes late).
async fn backoff_sleep(d: Duration, hunting: &AtomicBool) {
    let mut left = d;
    let mut slept = Duration::ZERO;
    while !left.is_zero() {
        if hunting.load(Ordering::Relaxed) && slept >= DIAL_HUNT {
            return;
        }
        let step = left.min(Duration::from_millis(250));
        sleep(step).await;
        left -= step;
        slept += step;
    }
}

fn jitter() -> u8 {
    let mut b = [0u8; 1];
    let _ = getrandom::fill(&mut b);
    b[0]
}

fn peer_id(e: &Enode) -> Result<PeerId, String> {
    e.id.parse::<B512>().map_err(|e| e.to_string())
}

async fn resolve(e: &Enode) -> Option<SocketAddr> {
    tokio::net::lookup_host((e.host.as_str(), e.port))
        .await
        .ok()?
        .next()
}

impl NetHandle {
    /// False with `--maxpeers 0`: no listener, discovery or dials.
    pub fn networking(&self) -> bool {
        self.networking
    }

    /// True when this node is accepting and dialing peers right now.
    pub fn online(&self) -> bool {
        self.networking && !self.paused.load(Ordering::SeqCst)
    }

    fn blocked(&self) -> Result<(), String> {
        if !self.networking {
            return Err(NETWORKING_DISABLED.into());
        }
        if self.paused.load(Ordering::SeqCst) {
            return Err(NETWORKING_PAUSED.into());
        }
        Ok(())
    }

    fn block_on<T>(&self, f: impl std::future::Future<Output = T>) -> T {
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::task::block_in_place(|| self.rt.block_on(f))
        } else {
            self.rt.block_on(f)
        }
    }

    /// Cancel dials, drop sessions, close listeners and discovery, keep the peer file and identity.
    pub fn stop_network(&self) -> Result<bool, String> {
        let mut parked = self
            .lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.stop_locked(&mut parked)
    }

    fn stop_locked(&self, parked: &mut Vec<Enode>) -> Result<bool, String> {
        if !self.networking {
            return Err(NETWORKING_DISABLED.into());
        }
        if self.paused.swap(true, Ordering::SeqCst) {
            return Ok(true);
        }
        // a failed start re-parks the configured targets `launch` added: keep one of each
        for e in self.abort_dials() {
            if !parked.contains(&e) {
                parked.push(e);
            }
        }
        for t in self
            .tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            t.abort();
        }
        self.peers.set_closed(true);
        let peers = self.peers.clone();
        self.block_on(async move {
            peers.disconnect_all().await;
        });
        self.listener_port.store(0, Ordering::Relaxed);
        self.discovery_port.store(0, Ordering::Relaxed);
        self.disc_table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        save(&self.peer_file);
        Ok(true)
    }

    /// Recreate listeners and discovery from the original configuration and resume redials.
    pub fn start_network(&self) -> Result<bool, String> {
        let mut parked = self
            .lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !self.networking {
            return Err(NETWORKING_DISABLED.into());
        }
        if !self.paused.load(Ordering::SeqCst) && self.listener_port.load(Ordering::Relaxed) != 0 {
            return Ok(true);
        }
        self.paused.store(false, Ordering::SeqCst);
        self.peers.set_closed(false);
        // the configured targets first (`launch`), then the cancelled runtime dials
        if let Err(e) = self.launch() {
            // undo the half start (listener, accept loop, dials) so a retry starts again
            let _ = self.stop_locked(&mut parked);
            return Err(e);
        }
        // one refused dial (the MAX_DIALS cap) must not drop the rest or fail the start
        for e in std::mem::take(&mut *parked) {
            if let Err(err) = self.add_peer(&e, false) {
                tracing::warn!(target: "net", "not resuming the dial of {e}: {err}");
            }
        }
        Ok(true)
    }

    pub fn runtime(&self) -> Handle {
        self.rt.clone()
    }

    fn spawn(&self, f: impl std::future::Future<Output = ()> + Send + 'static) {
        self.tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(self.rt.spawn(f));
    }

    /// Dials `e` now and again while it is not connected, with a bounded, jittered backoff after
    /// failures. One job per peer identity: adding the same peer again changes nothing, adding it
    /// with another endpoint replaces the job. A trusted peer also gets the trust of `xone_net`.
    pub fn add_peer(&self, e: &Enode, trusted: bool) -> Result<(), String> {
        let id = peer_id(e)?;
        self.blocked()?;
        let mut dials = self.dials.lock().unwrap_or_else(PoisonError::into_inner);
        dials.retain(|_, (_, t)| !t.is_finished());
        let known = dials.get(&id).map(|(old, _)| old == e);
        if known.is_none() && dials.len() >= MAX_DIALS {
            return Err(format!("too many dialled peers (at most {MAX_DIALS})"));
        }
        if trusted {
            self.peers.add_static(id);
        }
        if known == Some(true) {
            return Ok(());
        }
        let (peers, target, pf) = (self.peers.clone(), e.clone(), self.peer_file.clone());
        let hunting = self.want_snap.clone();
        let job = self.rt.spawn(async move {
            let mut fails = 0u32;
            loop {
                if peers.peer_ids().contains(&id) {
                    fails = 0;
                } else {
                    let ok = match resolve(&target).await {
                        // a failed dial is retried; the reason is the peer's
                        Some(addr) => {
                            let r = peers.dial(addr, id).await;
                            if let Err(e) = &r {
                                if fails == 0 {
                                    // the first failure of a run of them: why a static or boot node does not connect
                                    tracing::info!(target: "net", peer = %alloy_primitives::hex::encode(&id[..4]), "dial of a static or boot peer failed: {e}");
                                }
                            }
                            let ok = r.is_ok();
                            if ok {
                                remember(&pf, &peers, id, addr);
                            }
                            ok
                        }
                        None => false,
                    };
                    fails = if ok { 0 } else { fails.saturating_add(1) };
                }
                backoff_sleep(dial_backoff(fails.saturating_sub(1), jitter()), &hunting).await;
            }
        });
        if let Some((_, old)) = dials.insert(id, (e.clone(), job)) {
            old.abort();
        }
        Ok(())
    }

    /// One `--discovery.dns` pass: dial each endpoint [`dns_pick`] chooses once, at most
    /// [`DNS_DIAL_CONCURRENCY`] at a time; a success is remembered in the peer file. No redial job
    /// is created.
    async fn dns_dial_pass(&self, eps: Vec<Enode>, pass: usize) {
        let connected = self.peers.peer_ids();
        let free = self.bind.max_peers.saturating_sub(connected.len());
        let mut set = tokio::task::JoinSet::new();
        for e in dns_pick(&eps, &connected, free, pass) {
            while set.len() >= DNS_DIAL_CONCURRENCY {
                let _ = set.join_next().await;
            }
            let (peers, pf) = (self.peers.clone(), self.peer_file.clone());
            set.spawn(async move {
                let Ok(id) = peer_id(&e) else { return };
                if let Some(addr) = resolve(&e).await {
                    if peers.dial(addr, id).await.is_ok() {
                        remember(&pf, &peers, id, addr);
                    }
                }
            });
        }
        while set.join_next().await.is_some() {}
    }

    /// Stops redialling `id`. True if a job was running.
    pub fn remove_dial(&self, id: &PeerId) -> bool {
        // a job a stop parked is not resumed by the next start
        self.lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|e| peer_id(e).ok().as_ref() != Some(id));
        let job = self
            .dials
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        job.map(|(_, t)| t.abort()).is_some()
    }

    fn auto_advertise(&self) -> Option<(Arc<std::sync::RwLock<String>>, Enode)> {
        let fixed = self
            .bind
            .advertised
            .host
            .parse::<IpAddr>()
            .is_ok_and(|ip| !ip.is_loopback());
        (self.bind.nat == Nat::Auto && !fixed)
            .then(|| (self.enode.clone(), self.bind.advertised.clone()))
    }

    fn spawn_nat_probe(&self) {
        let prefer = match self.bind.nat {
            Nat::Auto => xone_net::nat::Prefer::Auto,
            Nat::Upnp => xone_net::nat::Prefer::Upnp,
            Nat::Pmp { gateway } => xone_net::nat::Prefer::Pmp {
                gateway: gateway.and_then(|ip| match ip {
                    IpAddr::V4(v) => Some(v),
                    IpAddr::V6(_) => None,
                }),
            },
            Nat::None | Nat::ExtIp(_) => return,
        };
        let enode = self.enode.clone();
        let start = self.bind.advertised.clone();
        let tcp = self.bind.listen.port();
        let udp = self.bind.udp.map(|a| a.port()).unwrap_or(tcp);
        // Probe, then probe again at half of each granted lease so the mappings do not lapse.
        // A failed renewal is logged and retried each minute; a node that never got a
        // mapping probes once. The task ends with stop_network and the node.
        self.spawn(async move {
            let mut mapped = false;
            loop {
                let m = tokio::task::spawn_blocking(move || {
                    xone_net::nat::probe(prefer, tcp, udp, std::time::Duration::from_secs(2))
                })
                .await
                .ok()
                .flatten();
                let next = match &m {
                    Some(m) => {
                        let url = Enode {
                            host: m.ip.to_string(),
                            ..start.clone()
                        }
                        .to_string();
                        let mut cur = enode.write().unwrap_or_else(PoisonError::into_inner);
                        if *cur != url {
                            tracing::info!(
                                target: "net",
                                "advertised address now {} ({})",
                                m.ip,
                                m.source
                            );
                            *cur = url;
                        }
                        mapped = true;
                        xone_net::nat::renew_after(m)
                    }
                    None if mapped => {
                        tracing::warn!(target: "net", "nat: port mapping renewal failed; retrying in 60 s");
                        Some(std::time::Duration::from_secs(60))
                    }
                    None => None,
                };
                let Some(wait) = next else { break };
                tokio::time::sleep(wait).await;
            }
        });
    }

    fn spawn_allowlist_hook(&self) {
        if self.allow.is_none() {
            return;
        }
        let h = self.clone();
        let _ = std::thread::Builder::new()
            .name("allowlist-sighup".into())
            .spawn(move || {
                use signal_hook::consts::SIGHUP;
                let Ok(mut signals) = signal_hook::iterator::Signals::new([SIGHUP]) else {
                    return;
                };
                for _ in signals.forever() {
                    match h.reload_allowlist() {
                        Ok(_) => tracing::info!(
                            target: "net",
                            "reloaded --permissions.nodes on SIGHUP"
                        ),
                        Err(e) => tracing::warn!(
                            target: "net",
                            "SIGHUP allowlist reload failed: {e}"
                        ),
                    }
                }
            });
    }

    fn launch(&self) -> Result<(), String> {
        let listener = self
            .block_on(TcpListener::bind(self.bind.listen))
            .map_err(|e| format!("p2p listen {}: {e}", self.bind.listen))?;
        if let Ok(at) = listener.local_addr() {
            self.listener_port.store(at.port(), Ordering::Relaxed);
            crate::endpoints::record("p2p", at);
        } else {
            crate::endpoints::record("p2p", listener.local_addr().unwrap_or(self.bind.listen));
        }
        let peers = self.peers.clone();
        self.spawn(accept_loop(listener, peers));
        for (e, trusted) in &self.bind.targets {
            self.add_peer(e, *trusted)?;
        }
        // after the static and trusted peers: the most recent peers of the persistent table
        let known: Vec<Enode> = self.peer_file.as_ref().map_or_else(Vec::new, |pf| {
            pf.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .best(self.bind.max_peers)
        });
        let targeted: Vec<&str> = self
            .bind
            .targets
            .iter()
            .map(|(e, _)| e.id.as_str())
            .collect();
        let known: Vec<Enode> = known
            .into_iter()
            .filter(|e| !targeted.contains(&e.id.as_str()))
            .collect();
        for e in &known {
            self.dial_once(e)?;
        }
        if self.peer_file.is_some() {
            let pf = self.peer_file.clone();
            self.spawn(async move {
                let mut t = interval(Duration::from_secs(SAVE_EVERY_SECS));
                t.tick().await;
                loop {
                    t.tick().await;
                    save(&pf);
                }
            });
        }
        if let Some(addr) = self.bind.udp {
            let sock = self
                .block_on(UdpSocket::bind(addr))
                .map_err(|e| format!("discovery listen {addr}: {e}"))?;
            if let Ok(at) = sock.local_addr() {
                self.discovery_port.store(at.port(), Ordering::Relaxed);
            }
            let mut d = Discv4::new(self.bind.key, addr, self.bind.listen.port())
                .with_restrict(self.bind.restrict.clone())
                .with_allowlist(self.disc_allow.clone());
            if self.bind.standard_ping {
                d = d.with_standard_ping();
            }
            let mut boots = vec![];
            // the boot nodes, and the known peers to seed the discovery table
            for b in self.bind.boots.iter().chain(&known) {
                if let Some(a) = self.block_on(resolve(b)) {
                    boots.push((
                        SocketAddr::new(a.ip(), b.discport.unwrap_or(b.port)),
                        peer_id(b)?,
                    ));
                }
            }
            let v5 = self.bind.discv5.then(|| Discv5Bind {
                boots: self.bind.v5_boots.clone(),
                discv4: self.bind.discv4,
                key: self.bind.key,
                advertised: self.bind.advertised.clone(),
                restrict: self.bind.restrict.clone(),
                tcp: {
                    let p = self.listener_port.load(Ordering::Relaxed);
                    if p == 0 {
                        self.bind.listen.port()
                    } else {
                        p
                    }
                },
            });
            self.spawn(discovery(
                sock,
                d,
                boots,
                self.peers.clone(),
                self.bind.max_peers,
                self.peer_file.clone(),
                Advertise {
                    enode: self.enode.clone(),
                    enr: self.enr.clone(),
                    start: self.bind.advertised.clone(),
                    auto: self.auto_advertise().is_some(),
                },
                v5,
                self.disc_table.clone(),
                self.want_snap.clone(),
            ));
        }
        if !self.bind.discovery_dns.is_empty() {
            let urls = self.bind.discovery_dns.clone();
            let h = self.clone();
            self.spawn(async move {
                let mut last: Vec<Option<u64>> = vec![None; urls.len()];
                let mut pass = 0usize;
                loop {
                    let mut eps_all = Vec::new();
                    for (i, url) in urls.iter().enumerate() {
                        let u = url.clone();
                        let seq = last[i];
                        let p = h.peers.clone();
                        // a record whose `eth` fork id EIP-2124 refuses is not dialed
                        let got = tokio::task::spawn_blocking(move || {
                            xone_net::enrtree::resolve_url_with(&u, seq, |e| p.enr_eth_ok(e))
                        })
                        .await;
                        match got {
                            Ok(Ok((seq, eps))) => {
                                last[i] = Some(seq);
                                eps_all.extend(eps.into_iter().map(|(id, ip, tcp, udp)| {
                                    crate::enode::Enode {
                                        id,
                                        host: ip.to_string(),
                                        port: tcp,
                                        discport: udp,
                                    }
                                }));
                            }
                            Ok(Err(e)) => {
                                tracing::warn!(target: "net", tree = url, error = %e, "discovery.dns tree refused");
                            }
                            Err(_) => {}
                        }
                    }
                    h.dns_dial_pass(eps_all, pass).await;
                    pass = pass.wrapping_add(1);
                    tokio::time::sleep(Duration::from_secs(600)).await;
                }
            });
        }
        self.spawn_nat_probe();
        Ok(())
    }

    /// Cancels every redial job; the endpoints they dialled.
    fn abort_dials(&self) -> Vec<Enode> {
        self.dials
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .map(|(_, (e, t))| {
                t.abort();
                e
            })
            .collect()
    }

    /// Dials `e` once (a peer of the persistent table); a success refreshes its entry.
    fn dial_once(&self, e: &Enode) -> Result<(), String> {
        let id = peer_id(e)?;
        if !self.networking {
            return Err(NETWORKING_DISABLED.into());
        }
        let (peers, e, pf) = (self.peers.clone(), e.clone(), self.peer_file.clone());
        self.spawn(async move {
            if peers.peer_ids().contains(&id) {
                return;
            }
            if let Some(addr) = resolve(&e).await {
                if peers.dial(addr, id).await.is_ok() {
                    remember(&pf, &peers, id, addr);
                }
            }
        });
        Ok(())
    }

    /// geth `admin_removePeer` (`trusted` false): ends the redial loop of `e`, drops it from the
    /// static set and disconnects it. `admin_removeTrustedPeer` (`trusted` true): drops the trusted
    /// mark only, the session stays (geth `p2p/server.go` `RemoveTrustedPeer`).
    pub fn remove_peer(&self, e: &Enode, trusted: bool) -> Result<(), String> {
        let id = peer_id(e)?;
        if trusted {
            self.peers.remove_trusted(&id);
            return Ok(());
        }
        self.remove_dial(&id);
        self.peers.remove_static(&id);
        Ok(())
    }
}

impl NetHandle {
    /// `admin_banPeer`: `who` is an enode URL or a 128-hex node id. Its redial loop ends,
    /// its session closes, and it is refused in and out until unbanned. Static and trusted marks
    /// stay (they apply again after an unban).
    pub fn ban(&self, who: &str) -> Result<bool, String> {
        let id = node_id(who)?;
        self.remove_dial(&id);
        self.peers.ban(id)
    }

    /// `admin_unbanPeer`: true when `who` was banned.
    pub fn unban(&self, who: &str) -> Result<bool, String> {
        Ok(self.peers.unban(&node_id(who)?))
    }

    /// `admin_bannedPeers`: the banned node ids, hex.
    pub fn banned(&self) -> Vec<String> {
        self.peers
            .banned()
            .iter()
            .map(|id| alloy_primitives::hex::encode(id.as_slice()))
            .collect()
    }

    /// `perm_getNodesAllowlist`.
    pub fn nodes_allowlist(&self) -> Result<Vec<String>, String> {
        self.allow.as_ref().map(|a| a.urls()).ok_or_else(|| {
            "node permissioning is not enabled; start with --permissions.nodes".into()
        })
    }

    /// `perm_addNodesToAllowlist`.
    pub fn add_nodes_to_allowlist(&self, nodes: &[String]) -> Result<Vec<String>, String> {
        let a = self.allow.as_ref().ok_or_else(|| {
            "node permissioning is not enabled; start with --permissions.nodes".to_string()
        })?;
        a.add(&self.peers, nodes)
    }

    /// `perm_removeNodesFromAllowlist`: listed peers are disconnected immediately.
    pub fn remove_nodes_from_allowlist(&self, nodes: &[String]) -> Result<Vec<String>, String> {
        let a = self.allow.as_ref().ok_or_else(|| {
            "node permissioning is not enabled; start with --permissions.nodes".to_string()
        })?;
        a.remove(&self.peers, nodes)
    }

    /// Reload `--permissions.nodes` from disk (SIGHUP).
    pub fn reload_allowlist(&self) -> Result<Vec<String>, String> {
        let a = self.allow.as_ref().ok_or_else(|| {
            "node permissioning is not enabled; start with --permissions.nodes".to_string()
        })?;
        a.reload(&self.peers)
    }
}

/// A node id from an enode URL or 128 hex digits (an optional `0x`).
fn node_id(who: &str) -> Result<PeerId, String> {
    if who.starts_with("enode://") {
        let e: Enode = who
            .parse()
            .map_err(|e: crate::enode::EnodeError| e.to_string())?;
        return peer_id(&e);
    }
    let h = who.strip_prefix("0x").unwrap_or(who);
    if h.len() != 128 {
        return Err(format!("{who:?}: an enode URL or a 128-hex node id"));
    }
    h.parse::<B512>().map_err(|e| e.to_string())
}

#[cfg(test)]
/// Reads the node allowlist. The file must exist; every static and trusted node
/// (`targets` marked true) must be listed.
fn allowlist(file: &Path, targets: &[(Enode, bool)]) -> Result<Vec<PeerId>, String> {
    load_allowlist(file, targets).map(|(_, ids)| ids)
}

fn load_allowlist(
    file: &Path,
    targets: &[(Enode, bool)],
) -> Result<(Vec<String>, Vec<PeerId>), String> {
    if !file.is_file() {
        return Err(format!(
            "--permissions.nodes: {}: no such file",
            file.display()
        ));
    }
    let urls = read_allowlist_urls(file)?;
    let mut ids = Vec::new();
    for u in &urls {
        let e: Enode = u
            .parse()
            .map_err(|e| format!("--permissions.nodes: {u}: {e}"))?;
        ids.push(peer_id(&e)?);
    }
    for (e, trusted) in targets {
        if *trusted && !ids.contains(&peer_id(e)?) {
            return Err(format!(
                "--permissions.nodes: static or trusted node {} is not in the allowlist",
                e.id
            ));
        }
    }
    Ok((urls, ids))
}

/// Runtime node allowlist: the file is the source of truth, rewritten atomically on
/// `perm_*` and reloaded on SIGHUP.
pub struct AllowCtl {
    path: PathBuf,
    reserved: Vec<Enode>,
    urls: Mutex<Vec<String>>,
    disc: Arc<RwLock<Option<HashSet<PeerId>>>>,
}

#[derive(Deserialize)]
struct TomlAllow {
    nodes: Vec<String>,
}

/// Reads allowlist URLs: a JSON array of enode URLs, or a TOML file with `nodes = [...]`.
fn read_allowlist_urls(file: &Path) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(file)
        .map_err(|e| format!("--permissions.nodes: {}: {e}", file.display()))?;
    if let Ok(urls) = serde_json::from_str::<Vec<String>>(&text) {
        return Ok(urls);
    }
    match toml::from_str::<TomlAllow>(&text) {
        Ok(t) => Ok(t.nodes),
        Err(e) => Err(format!(
            "--permissions.nodes: {}: not a JSON array or TOML `nodes` list ({e})",
            file.display()
        )),
    }
}

/// tmp, fsync, rename. The password never lives here; these are enode URLs.
fn write_allowlist(path: &Path, urls: &[String]) -> Result<(), String> {
    let text = serde_json::to_vec_pretty(urls).map_err(|e| e.to_string())?;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(&text)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

impl AllowCtl {
    fn urls(&self) -> Vec<String> {
        self.urls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn apply(&self, peers: &Peers, urls: Vec<String>) -> Result<Vec<String>, String> {
        let mut seen = HashSet::new();
        let mut ids = Vec::new();
        let mut out = Vec::new();
        for u in &urls {
            let e: Enode = u.parse().map_err(|e| format!("allowlist: {u}: {e}"))?;
            let id = peer_id(&e)?;
            if seen.insert(id) {
                ids.push(id);
                out.push(e.to_string());
            }
        }
        for e in &self.reserved {
            let id = peer_id(e)?;
            if !seen.contains(&id) {
                return Err(format!(
                    "static or trusted node {} is not in the allowlist",
                    e.id
                ));
            }
        }
        write_allowlist(&self.path, &out)?;
        peers.set_allowlist(Some(ids.clone()));
        *self.disc.write().unwrap_or_else(PoisonError::into_inner) =
            Some(ids.into_iter().collect());
        *self.urls.lock().unwrap_or_else(PoisonError::into_inner) = out.clone();
        Ok(out)
    }

    fn add(&self, peers: &Peers, more: &[String]) -> Result<Vec<String>, String> {
        let mut urls = self.urls();
        urls.extend(more.iter().cloned());
        self.apply(peers, urls)
    }

    fn remove(&self, peers: &Peers, drop: &[String]) -> Result<Vec<String>, String> {
        let mut drop_ids = HashSet::new();
        for u in drop {
            let e: Enode = u.parse().map_err(|e| format!("allowlist: {u}: {e}"))?;
            drop_ids.insert(peer_id(&e)?);
        }
        let urls: Vec<String> = self
            .urls()
            .into_iter()
            .filter(|u| {
                u.parse::<Enode>()
                    .ok()
                    .and_then(|e| peer_id(&e).ok())
                    .is_none_or(|id| !drop_ids.contains(&id))
            })
            .collect();
        self.apply(peers, urls)
    }

    fn reload(&self, peers: &Peers) -> Result<Vec<String>, String> {
        let urls = read_allowlist_urls(&self.path)?;
        self.apply(peers, urls)
    }
}

pub struct NetService {
    rt: Option<Runtime>,
    h: NetHandle,
}

impl NetService {
    /// Reads the peer lists of the config and the datadir. `rt` is owned by this service, the first
    /// to start and the last to stop; the others spawn on its handle.
    pub fn new(
        cfg: &Config,
        rt: Runtime,
        peers: Peers,
        key: SecretKey,
        pc: &PeersConfig,
    ) -> Result<Self, String> {
        let mut boots = vec![];
        let mut user_v5 = vec![];
        for b in &cfg.p2p.bootnodes {
            let (enode, enr) = parse_boot(b)?;
            boots.extend(enode);
            user_v5.extend(enr);
        }
        // no explicit list, discovery on and peers allowed: seed from the built-in list
        // of the XDC network, seed.xdc.dev first (empty for any other chain).
        if boots.is_empty()
            && user_v5.is_empty()
            && !cfg.p2p.discovery_off()
            && cfg.p2p.max_peers > 0
        {
            for b in crate::bootnodes::defaults(pc.network_id, pc.genesis) {
                boots.push(
                    b.parse::<Enode>()
                        .map_err(|e| format!("built-in bootnode: {e}"))?,
                );
            }
            if !boots.is_empty() {
                tracing::info!(target: "net", n = boots.len(), "using the built-in bootnodes of this network");
            }
        }
        let mut targets: Vec<(Enode, bool)> = boots.iter().map(|b| (b.clone(), false)).collect();
        for (file, trusted) in [("static-nodes.json", true), ("trusted-nodes.json", true)] {
            for e in read_peer_file(&cfg.datadir.join(file)).map_err(|e| e.to_string())? {
                targets.push((e, trusted));
            }
        }
        let disc_allow = Arc::new(RwLock::new(None));
        let allow = if let Some(file) = &cfg.p2p.permissions_nodes {
            let (urls, ids) = load_allowlist(file, &targets)?;
            peers.set_allowlist(Some(ids.clone()));
            *disc_allow.write().unwrap_or_else(PoisonError::into_inner) =
                Some(ids.into_iter().collect());
            Some(Arc::new(AllowCtl {
                path: file.clone(),
                reserved: targets
                    .iter()
                    .filter(|(_, trusted)| *trusted)
                    .map(|(e, _)| e.clone())
                    .collect(),
                urls: Mutex::new(urls),
                disc: disc_allow.clone(),
            }))
        } else {
            None
        };
        // a node that only talks to loopback peers and does no discovery has no reason to listen outside
        let loopback = cfg.p2p.discovery_off()
            && !targets.is_empty()
            && targets
                .iter()
                .all(|(e, _)| e.host.parse::<IpAddr>().is_ok_and(|a| a.is_loopback()));
        // `--nat`: refused before anything opens when the value is not a documented one
        let nat = nat_for(&cfg.p2p)?;
        let id = xone_net::rlpx::peer_id(&key);
        let (listen, udp, enode) =
            endpoints(&cfg.p2p, loopback, &alloy_primitives::hex::encode(id))?;
        let peer_file = (!cfg.p2p.peers_nopersist).then(|| {
            let path = cfg
                .p2p
                .peers_file
                .clone()
                .unwrap_or_else(|| cfg.datadir.join("peers.json"));
            let (pf, note) = PeerFile::load(&path, unix_now());
            if let Some(n) = note {
                eprintln!("net: {n}");
            }
            Arc::new(Mutex::new(pf))
        });
        Ok(Self {
            h: NetHandle {
                id,
                enode: Arc::new(std::sync::RwLock::new(enode.to_string())),
                enr: Arc::default(),
                listen: listen.to_string(),
                name: pc.name.clone(),
                network_id: pc.network_id,
                genesis: pc.genesis,
                peers,
                rt: rt.handle().clone(),
                tasks: Arc::default(),
                dials: Arc::default(),
                peer_file,
                networking: cfg.p2p.max_peers > 0,
                listener_port: std::sync::Arc::new(AtomicU16::new(0)),
                discovery_port: std::sync::Arc::new(AtomicU16::new(0)),
                disc_table: DiscTable::default(),
                disc_allow: disc_allow.clone(),
                allow,
                bind: Arc::new(NetBind {
                    key,
                    listen,
                    udp,
                    targets: targets.clone(),
                    boots: boots.clone(),
                    max_peers: cfg.p2p.max_peers as usize,
                    restrict: cfg.netrestrict()?,
                    nat,
                    advertised: enode.clone(),
                    discovery_dns: dns_urls(&cfg.p2p, pc.network_id, pc.genesis),
                    standard_ping: pc.standard_ping,
                    discv5: discv5_on(&cfg.p2p, pc.network_id, pc.genesis),
                    discv4: cfg.p2p.discv4,
                    v5_boots: crate::bootnodes::v5_enrs(pc.network_id, pc.genesis)
                        .into_iter()
                        .filter_map(|e| e.parse().ok())
                        .chain(user_v5)
                        .collect(),
                }),
                paused: Arc::new(AtomicBool::new(false)),
                lifecycle: Arc::default(),
                want_snap: Arc::new(AtomicBool::new(false)),
            },
            rt: Some(rt),
        })
    }

    pub fn handle(&self) -> NetHandle {
        self.h.clone()
    }

    /// stops the listener, discovery and dials but keeps the sessions and their runtime, for
    /// a new net service over the same [`Peers`]. `None` when the service had already stopped.
    pub fn release(&mut self) -> Option<Runtime> {
        self.h.abort_dials();
        for t in self
            .h
            .tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            t.abort();
        }
        save(&self.h.peer_file);
        self.rt.take()
    }
}

/// geth `p2p/server.go` `inboundThrottleTime`: a public address may start one inbound handshake
/// in this window.
const INBOUND_THROTTLE: Duration = Duration::from_secs(30);
/// Source addresses remembered for the throttle; beyond it the oldest entry is forgotten.
const INBOUND_HISTORY_MAX: usize = 4096;

/// The address as the throttle keys it: an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is the IPv4
/// address, so one host cannot double its share by switching socket families. An IPv6 address is
/// masked to its /64 (one end-site subnet), so a host cannot get a fresh key per connection
/// by taking a new address from its own prefix.
fn source_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => {
            let s = a.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

/// Loopback, private and link-local sources are not throttled (geth `netutil.IsLAN`): local tools,
/// containers and test networks reconnect freely.
fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.is_loopback() || a.is_private() || a.is_link_local() || a.is_unspecified()
        }
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            a.is_loopback()
                || a.is_unspecified()
                || (s & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (s & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
    }
}

/// When each public source address last started an inbound handshake, bounded in size.
#[derive(Debug, Default)]
struct InboundThrottle {
    seen: HashMap<IpAddr, std::time::Instant>,
}

impl InboundThrottle {
    /// True when a connection from `ip` may start a handshake now; records it.
    fn admit(&mut self, ip: IpAddr, now: std::time::Instant) -> bool {
        let ip = source_key(ip);
        if is_lan(ip) {
            return true;
        }
        let fresh = |at: &std::time::Instant| now.saturating_duration_since(*at) < INBOUND_THROTTLE;
        if self.seen.get(&ip).is_some_and(fresh) {
            return false;
        }
        if self.seen.len() >= INBOUND_HISTORY_MAX {
            self.seen.retain(|_, at| fresh(at));
            if self.seen.len() >= INBOUND_HISTORY_MAX {
                let oldest = self.seen.iter().min_by_key(|(_, at)| **at).map(|(k, _)| *k);
                if let Some(k) = oldest {
                    self.seen.remove(&k);
                }
            }
        }
        self.seen.insert(ip, now);
        true
    }
}

async fn accept_loop(l: TcpListener, peers: Peers) {
    let mut throttle = InboundThrottle::default();
    loop {
        let Ok((tcp, from)) = l.accept().await else {
            sleep(Duration::from_millis(100)).await;
            continue;
        };
        // a public address that just tried is closed before any handshake work
        if !throttle.admit(from.ip(), std::time::Instant::now()) {
            drop(tcp);
            continue;
        }
        let peers = peers.clone();
        tokio::spawn(async move {
            // a refused or failed handshake is the peer's; `Peers` has already answered it
            let _ = peers.accept(tcp).await;
        });
    }
}

/// Nodes dialled per tick while a snap sync waits for its first snap/1 peer (16 otherwise): few
/// nodes of the network serve snap, so the sample must be wide.
const SNAP_HUNT_DIALS: usize = 64;
/// Slots of outbound eth-only peers freed per tick when the table is nearly full during that wait.
const SNAP_HUNT_FREE: usize = 8;

/// A discovered node is dialled at most once in this window.
const REDIAL_COOLDOWN_MS: u64 = 30_000;
/// Identities remembered for the redial cooldown. Discovery dials at most 16 nodes per 5 s tick,
/// so live cooldowns stay far below this; the bound only matters under table churn.
const DIAL_HISTORY_MAX: usize = 4096;

/// When each discovered identity was last dialled, bounded in size. Expired entries are
/// released when room is needed; an identity still in its cooldown is never forgotten to make
/// room for another, the new identity waits instead.
#[derive(Debug, Default)]
struct DialHistory {
    at: HashMap<PeerId, u64>,
}

impl DialHistory {
    /// Records a dial of `id` at `now` and returns true when it may be dialled now: it is unknown
    /// or its cooldown has passed, and there is room to remember it.
    fn try_mark(&mut self, id: PeerId, now: u64) -> bool {
        self.try_mark_bounded(id, now, DIAL_HISTORY_MAX)
    }

    fn try_mark_bounded(&mut self, id: PeerId, now: u64, max: usize) -> bool {
        let expired = |at: u64| now.saturating_sub(at) > REDIAL_COOLDOWN_MS;
        match self.at.get(&id) {
            Some(at) if !expired(*at) => return false,
            Some(_) => {}
            None if self.at.len() >= max => {
                self.at.retain(|_, at| !expired(*at));
                if self.at.len() >= max {
                    return false;
                }
            }
            None => {}
        }
        self.at.insert(id, now);
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.at.len()
    }
}

/// The advertised enode URL shared with the NAT probe, the enode it starts from, and whether
/// `--nat any` lets discovery rewrite its IP from pongs. Discovery copies the current URL
/// into the discv4 ENR each tick.
struct Advertise {
    enode: Arc<std::sync::RwLock<String>>,
    enr: Arc<std::sync::RwLock<String>>,
    start: Enode,
    auto: bool,
}

/// What `--discovery.v5` needs to put a signed local ENR on the shared UDP socket.
struct Discv5Bind {
    boots: Vec<discv5::Enr>,
    /// false: discv5 only; discv4 packets are neither sent nor answered.
    discv4: bool,
    key: SecretKey,
    advertised: Enode,
    tcp: u16,
    /// `--netrestrict`: nodes outside it are kept out of the discv5 table.
    restrict: Option<xone_net::netrestrict::NetRestrict>,
}

/// discv4: bond with the boot nodes, ask the table for the nodes closest to a random target every 5 s,
/// and dial the nodes it learned (at most once in 30 s each) while below `max_peers`.
/// When `--discovery.v5` is on, discv5 owns the UDP recv loop and unrecognized frames
/// (discv4 packets) are handed to `Discv4::handle`; XDC discv4 is unchanged when the flag is off.
#[allow(
    clippy::too_many_arguments,
    reason = "discovery needs the socket, table, peer store, dialing limits, NAT advertisement and optional discv5"
)]
async fn discovery(
    sock: UdpSocket,
    mut d: Discv4,
    boots: Vec<(SocketAddr, PeerId)>,
    peers: Peers,
    max: usize,
    pf: SharedPeerFile,
    advertise: Advertise,
    v5: Option<Discv5Bind>,
    table_out: DiscTable,
    want_snap: Arc<AtomicBool>,
) {
    // Unix milliseconds: discv4 expirations are absolute Unix seconds (geth-XDC
    // p2p/discover/v4_udp.go:269 `time.Now().Add(expiration).Unix()`), not uptime.
    let now = || {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        u64::try_from(ms).unwrap_or(u64::MAX)
    };
    // a fresh socket reports no readiness until the reactor has seen it, and `try_send_to` would drop
    // the first datagrams
    let _ = sock.writable().await;
    let sock = Arc::new(sock);
    let mut sock_t = sock.clone();
    let udp_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);

    // Keep the `Discv5` service alive: dropping it shuts the v5 tasks down.
    let mut discv5_svc = None;
    let mut v5_events = None;
    // `--discovery.v4=false` always comes with discv5 (`discv5_on`)
    let v4 = v5.as_ref().is_none_or(|b| b.discv4);
    let v5_restrict = v5.as_ref().and_then(|b| b.restrict.clone());
    if let Some(bind) = v5 {
        match start_discv5(sock.clone(), &bind, udp_port).await {
            Ok((svc, ev)) => {
                tracing::info!(
                    target: "net",
                    "discv5 listening on the discovery UDP port {udp_port}"
                );
                for e in bind
                    .boots
                    .iter()
                    .filter(|e| v5_enr_allowed(v5_restrict.as_ref(), e))
                {
                    let _ = svc.add_enr(e.clone());
                }
                discv5_svc = Some(svc);
                v5_events = Some(ev);
            }
            Err(e) => tracing::error!(target: "net", "discv5 failed to start: {e}"),
        }
    }
    let _ = discv5_svc.as_ref();

    for (addr, id) in boots.iter().filter(|_| v4) {
        d.ping(now(), *addr, *id, &mut sock_t);
    }
    let mut tick = interval(Duration::from_secs(5));
    let mut tried = DialHistory::default();
    let dm = peers.disc_meter();
    d = d.with_meter(dm.clone());
    // discv5 lookup answers come back here and feed the dialer
    let (lk_tx, mut lk_rx) = tokio::sync::mpsc::channel::<Vec<discv5::Enr>>(8);
    let mut v5_eth = None;
    let mut buf = vec![0u8; 2048];
    loop {
        tokio::select! {
            r = sock.recv_from(&mut buf), if v5_events.is_none() => {
                if let Ok((n, from)) = r {
                    // an invalid or unsolicited packet is dropped, as the protocol says
                    let _ = d.handle(now(), from, &buf[..n], &mut sock_t);
                }
            }
            ev = async {
                match v5_events.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                use xone_net::disc_meter::{IN, OUT};
                match &ev {
                    Some(Event::TalkRequest(_)) => dm.v5(IN, 2),
                    Some(Event::SessionEstablished(..)) => dm.v5(IN, 3),
                    Some(Event::NodeInserted { .. }) => dm.v5(IN, 4),
                    _ => {}
                }
                match ev {
                    Some(Event::UnrecognizedFrame(frame)) if v4 => {
                        let _ = d.handle(now(), frame.src_address, &frame.packet, &mut sock_t);
                    }
                    Some(Event::TalkRequest(_req)) => {
                        // empty TALKRESP is sent on drop
                    }
                    // a node outside --netrestrict leaves the table (it is then neither
                    // pinged nor named in a NODES answer); the dialer refuses it as before
                    Some(Event::NodeInserted { node_id, .. }) => {
                        if let Some(svc) = discv5_svc.as_ref() {
                            if svc
                                .find_enr(&node_id)
                                .is_some_and(|e| !v5_enr_allowed(v5_restrict.as_ref(), &e))
                            {
                                svc.remove_node(&node_id);
                            }
                        }
                    }
                    Some(Event::SessionEstablished(enr, from))
                        if !xone_net::netrestrict::allowed(v5_restrict.as_ref(), from.ip())
                            || !v5_enr_allowed(v5_restrict.as_ref(), &enr) =>
                    {
                        if let Some(svc) = discv5_svc.as_ref() {
                            svc.remove_node(&enr.node_id());
                        }
                    }
                    Some(Event::SessionEstablished(enr, _)) => {
                        // Incoming peers are only pinged after `ping_interval` by default
                        // (5 minutes). Hive FindnodeResults waits 60s for a revalidation
                        // PING, so ping immediately once the session exists.
                        if let Some(svc) = discv5_svc.as_ref() {
                            dm.v5(OUT, 1);
                            let fut = svc.send_ping(enr);
                            tokio::spawn(async move {
                                let _ = fut.await;
                            });
                        }
                    }
                    Some(_) => {}
                    None => v5_events = None,
                }
            }
            Some(found) = lk_rx.recv() => {
                let connected = peers.peer_ids();
                for enr in found {
                    let Some((id, addr)) = v5_dial_target(&enr, |e| peers.enr_eth_ok(e)) else {
                        continue;
                    };
                    if connected.len() < max
                        && !connected.contains(&id)
                        && !peers.outbound_group_full(&id, addr.ip())
                        && tried.try_mark(id, now())
                    {
                        let (p, pf) = (peers.clone(), pf.clone());
                        tokio::spawn(async move {
                            if p.dial(addr, id).await.is_ok() {
                                remember(&pf, &p, id, addr);
                            }
                        });
                    }
                }
            }
            _ = tick.tick() => {
                let t = now();
                d.expire(t);
                *table_out.lock().unwrap_or_else(PoisonError::into_inner) = d.table().buckets();
                // Ethereum rules: both ENRs carry our current fork id under `eth`; discv5 also
                // looks up a random target and dials what it finds
                // an ENR update of a table node sends no event, so the table is
                // checked against --netrestrict on every tick
                if let (Some(r), Some(svc)) = (v5_restrict.as_ref(), discv5_svc.as_ref()) {
                    for id in v5_outside(r, &svc.table_entries_enr()) {
                        svc.remove_node(&id);
                    }
                }
                let eth = peers.enr_eth();
                d.set_eth_fork(eth);
                if let (Some(f), Some(svc)) = (eth, discv5_svc.as_ref()) {
                    if v5_eth != Some(f) && svc.enr_insert("eth", &vec![f]).is_ok() {
                        v5_eth = Some(f);
                    }
                    if peers.peer_ids().len() < max {
                        let mut id = [0u8; 32];
                        if getrandom::fill(&mut id).is_ok() {
                            dm.v5(xone_net::disc_meter::OUT, 0);
                            let fut = svc.find_node(enr::NodeId::new(&id));
                            let tx = lk_tx.clone();
                            tokio::spawn(async move {
                                if let Ok(found) = fut.await {
                                    let _ = tx.send(found).await;
                                }
                            });
                        }
                    }
                }
                if advertise.auto {
                    if let Some(ip) = d.external_ip(t) {
                        let url = Enode {
                            host: ip.to_string(),
                            ..advertise.start.clone()
                        }
                        .to_string();
                        let mut cur = advertise.enode.write().unwrap_or_else(PoisonError::into_inner);
                        if *cur != url {
                            tracing::info!(target: "net", "advertised address now {ip} (discovery)");
                            *cur = url;
                        }
                    }
                }
                // the ENR carries the advertised address, whoever set it (NAT probe, pongs)
                let cur = advertise.enode.read().unwrap_or_else(PoisonError::into_inner).clone();
                if let Ok(e) = cur.parse::<Enode>() {
                    if let Ok(ip) = e.host.trim_matches(['[', ']']).parse::<IpAddr>() {
                        d.set_advertised(ip, e.discport.unwrap_or(e.port), e.port);
                    }
                }
                *advertise.enr.write().unwrap_or_else(PoisonError::into_inner) =
                    xone_net::enrtree::enr_text(&d.local_enr());
                d.revalidate(t, &mut sock_t);
                if v4 && d.table().is_empty() {
                    // nobody has answered yet: bond with the boot nodes again
                    for (addr, id) in &boots {
                        d.ping(t, *addr, *id, &mut sock_t);
                    }
                }
                let mut target = [0u8; 64];
                if getrandom::fill(&mut target).is_ok() {
                    let target = PeerId::from(target);
                    for n in d.table().closest(&alloy_primitives::keccak256(target), 16) {
                        d.find_node(t, &n, target, &mut sock_t);
                    }
                }
                let hunting = want_snap.load(Ordering::Relaxed);
                if hunting && peers.peer_ids().len() + SNAP_HUNT_FREE >= max {
                    // the slots are full of peers that cannot serve the snap sync: free a few
                    for s in peers
                        .snapshot()
                        .into_iter()
                        .filter(|s| s.snap_version == 0 && !s.inbound && !s.trusted && !s.r#static)
                        .take(SNAP_HUNT_FREE)
                    {
                        let _ = peers.disconnect(&s.id, DisconnectReason::UselessPeer);
                    }
                }
                let connected = peers.peer_ids();
                if connected.len() < max {
                    // a random part of the table each pass, not always the nodes nearest to one point
                    let mut seed = [0u8; 8];
                    let _ = getrandom::fill(&mut seed);
                    let take = if hunting { SNAP_HUNT_DIALS } else { 16 };
                    for n in d.table().sample(u64::from_le_bytes(seed), take) {
                        if !connected.contains(&n.id)
                            && !peers.outbound_group_full(&n.id, n.addr.ip())
                            && tried.try_mark(n.id, t)
                        {
                            let (p, addr) = (peers.clone(), SocketAddr::new(n.addr.ip(), n.tcp));
                            let pf = pf.clone();
                            tokio::spawn(async move {
                                if p.dial(addr, n.id).await.is_ok() {
                                    remember(&pf, &p, n.id, addr);
                                }
                            });
                        }
                    }
                }
            }
        }
    }
}

/// the table nodes whose ENR is not inside `--netrestrict`.
fn v5_outside(r: &xone_net::netrestrict::NetRestrict, enrs: &[discv5::Enr]) -> Vec<enr::NodeId> {
    enrs.iter()
        .filter(|e| !v5_enr_allowed(Some(r), e))
        .map(discv5::Enr::node_id)
        .collect()
}

/// whether every address of `enr` is inside `--netrestrict`; with a restriction, an
/// ENR without an address is refused.
fn v5_enr_allowed(r: Option<&xone_net::netrestrict::NetRestrict>, enr: &discv5::Enr) -> bool {
    let Some(r) = r else { return true };
    let ips: Vec<IpAddr> = enr
        .ip4()
        .map(IpAddr::from)
        .into_iter()
        .chain(enr.ip6().map(IpAddr::from))
        .collect();
    !ips.is_empty() && ips.iter().all(|ip| r.contains(*ip))
}

/// Where to dial a node discv5 found: its node id and TCP address, unless `accept` refuses the
/// fork id of its ENR `eth` entry (`None` when it has none) or it has no usable address.
fn v5_dial_target(
    enr: &discv5::Enr,
    accept: impl Fn(Option<xone_net::eth::StatusForkId>) -> bool,
) -> Option<(PeerId, SocketAddr)> {
    let eth = enr
        .get_raw_rlp("eth")
        .and_then(xone_net::discv4::parse_enr_eth);
    if !accept(eth) {
        return None;
    }
    let addr = match (enr.ip4(), enr.tcp4(), enr.ip6(), enr.tcp6()) {
        (Some(ip), Some(tcp), _, _) => SocketAddr::new(ip.into(), tcp),
        (_, _, Some(ip), Some(tcp)) => SocketAddr::new(ip.into(), tcp),
        _ => return None,
    };
    let key =
        secp256k1::PublicKey::from_slice(&enr::EnrPublicKey::encode(&enr.public_key())).ok()?;
    Some((PeerId::from_slice(&key.serialize_uncompressed()[1..]), addr))
}

/// How often discv5 pings each node it has a session with. Hive FindnodeResults waits 60 s for a
/// revalidation PING, and a new session is pinged at once (see `SessionEstablished`), so 30 s stays
/// inside that wait. The crate default is 5 minutes; 1 s pinged every connected node every second.
const DISCV5_PING_INTERVAL: Duration = Duration::from_secs(30);

/// Starts discv5 on the already-bound discovery socket and returns the event stream
/// (unrecognized frames are discv4 packets; talk requests get an empty TALKRESP on drop).
async fn start_discv5(
    sock: Arc<UdpSocket>,
    bind: &Discv5Bind,
    udp_port: u16,
) -> Result<(Discv5, tokio::sync::mpsc::Receiver<Event>), String> {
    let mut key_bytes = bind.key.secret_bytes();
    let enr_key = CombinedKey::secp256k1_from_bytes(&mut key_bytes)
        .map_err(|e| format!("discv5 key: {e}"))?;
    let ip: IpAddr = bind
        .advertised
        .host
        .parse()
        .map_err(|e| format!("discv5 advertised host {}: {e}", bind.advertised.host))?;
    let mut b = discv5::Enr::builder();
    match ip {
        IpAddr::V4(v4) => {
            b.ip4(v4).udp4(udp_port).tcp4(bind.tcp);
        }
        IpAddr::V6(v6) => {
            b.ip6(v6).udp6(udp_port).tcp6(bind.tcp);
        }
    }
    let enr = b.build(&enr_key).map_err(|e| format!("discv5 enr: {e}"))?;
    // Classify the already-bound socket by family; Hive binds IPv4 0.0.0.0.
    let listen = match sock.local_addr() {
        Ok(SocketAddr::V6(v6)) if v6.ip().to_ipv4_mapped().is_none() => ListenConfig::FromSockets {
            ipv4: None,
            ipv6: Some(sock),
        },
        _ => ListenConfig::FromSockets {
            ipv4: Some(sock),
            ipv6: None,
        },
    };
    // The advertised IP is already set (`--nat extip:` in Hive); do not rewrite it from pongs.
    let config = ConfigBuilder::new(listen)
        .disable_enr_update()
        .ping_interval(DISCV5_PING_INTERVAL)
        .build();
    let mut svc = Discv5::new(enr, enr_key, config).map_err(|e| e.to_string())?;
    svc.start()
        .await
        .map_err(|e| format!("discv5 start: {e}"))?;
    let ev = svc
        .event_stream()
        .await
        .map_err(|e| format!("discv5 events: {e}"))?;
    Ok((svc, ev))
}

impl Service for NetService {
    fn name(&self) -> &str {
        "net"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let err = |e: String| ServiceError(e);
        if self.rt.is_none() {
            return Err(err("net service restarted".into()));
        };
        if !self.h.networking {
            // `--maxpeers 0`: a node that admits no peer opens no port and dials nobody;
            // local RPC and offline work run as usual
            tracing::info!(target: "net", "networking disabled (--maxpeers 0): no listener, discovery or dials");
            return Ok(());
        }
        self.h.launch().map_err(err)?;
        self.h.spawn_allowlist_hook();
        Ok(())
    }

    fn stop(&mut self) {
        self.h.abort_dials();
        for t in self
            .h
            .tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
        {
            t.abort();
        }
        save(&self.h.peer_file);
        if let Some(rt) = self.rt.take() {
            let peers = self.h.peers.clone();
            // sessions get a Disconnect and are aborted after the grace time of `Peers`
            rt.block_on(async move {
                peers.shutdown().await;
            });
            rt.shutdown_timeout(Duration::from_secs(1));
        }
    }
}

#[cfg(test)]
mod throttle_tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn repeated_public_sources_are_throttled_and_others_still_connect() {
        let mut t = InboundThrottle::default();
        let now = std::time::Instant::now();
        let a: IpAddr = "8.8.8.8".parse().unwrap();
        let b: IpAddr = "1.1.1.1".parse().unwrap();
        assert!(t.admit(a, now));
        // the same address again within the window: refused, however many times it tries
        for _ in 0..100 {
            assert!(!t.admit(a, now + Duration::from_secs(1)));
        }
        // unrelated addresses still connect
        assert!(t.admit(b, now + Duration::from_secs(1)));
        // after the window the address may try again
        assert!(t.admit(a, now + INBOUND_THROTTLE));
    }

    #[test]
    fn ipv4_mapped_ipv6_is_the_same_source_and_lan_is_not_throttled() {
        let mut t = InboundThrottle::default();
        let now = std::time::Instant::now();
        let v4 = IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4));
        let mapped = IpAddr::V6(Ipv4Addr::new(8, 8, 4, 4).to_ipv6_mapped());
        assert_eq!(source_key(mapped), v4);
        assert!(t.admit(mapped, now));
        assert!(!t.admit(v4, now));
        // a public IPv6 address is keyed by its /64
        let v6: IpAddr = "2001:4860:4860::8888".parse().unwrap();
        assert!(t.admit(v6, now) && !t.admit(v6, now));
        let same64: IpAddr = "2001:4860:4860:0:dead:beef:1:2".parse().unwrap();
        assert_eq!(source_key(same64), source_key(v6));
        assert!(!t.admit(same64, now));
        let other64: IpAddr = "2001:4860:4860:1::8888".parse().unwrap();
        assert_ne!(source_key(other64), source_key(v6));
        assert!(t.admit(other64, now));
        // loopback, private and link-local sources reconnect freely
        for lan in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "10.1.2.3".parse().unwrap(),
            "192.168.1.9".parse().unwrap(),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            "fd00::1".parse().unwrap(),
            "fe80::1".parse().unwrap(),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        ] {
            assert!(t.admit(lan, now) && t.admit(lan, now), "{lan}");
        }
    }

    #[test]
    fn throttle_history_is_bounded() {
        // one address per /64: the throttle keys IPv6 on its /64
        let mut t = InboundThrottle::default();
        let now = std::time::Instant::now();
        for i in 0..(INBOUND_HISTORY_MAX as u32 + 100) {
            let ip = IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0xdb8,
                (i >> 16) as u16,
                i as u16,
                0,
                0,
                0,
                1,
            ));
            assert!(t.admit(ip, now));
        }
        assert!(t.seen.len() <= INBOUND_HISTORY_MAX);
    }
}

#[cfg(test)]
mod dial_tests {
    use super::*;

    /// a snap sync that waits for a snap peer ends a long redial sleep after a second; any other sleep lasts as long as it was asked to.
    #[test]
    fn a_redial_sleep_is_cut_short_only_while_a_snap_sync_waits() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap_or_else(|e| panic!("runtime: {e}"));
        let hunting = AtomicBool::new(true);
        let t = std::time::Instant::now();
        rt.block_on(backoff_sleep(Duration::from_secs(120), &hunting));
        let cut = t.elapsed();
        assert!(
            cut >= DIAL_HUNT && cut < DIAL_HUNT + Duration::from_secs(1),
            "{cut:?}"
        );
        let calm = AtomicBool::new(false);
        let t = std::time::Instant::now();
        rt.block_on(backoff_sleep(Duration::from_millis(1_500), &calm));
        assert!(t.elapsed() >= Duration::from_millis(1_500));
    }

    fn pid(i: u32) -> PeerId {
        let mut b = [0u8; 64];
        b[..4].copy_from_slice(&i.to_be_bytes());
        PeerId::from(b)
    }

    #[test]
    fn dial_history_is_bounded_and_expires() {
        let mut h = DialHistory::default();
        // churning far more identities than the capacity cannot grow memory
        for i in 0..10_000u32 {
            h.try_mark_bounded(pid(i), u64::from(i) * 1_000, 64);
            assert!(h.len() <= 64);
        }
        // an identity in its cooldown is refused, after it may be retried
        let mut h = DialHistory::default();
        assert!(h.try_mark_bounded(pid(1), 0, 2));
        assert!(!h.try_mark_bounded(pid(1), REDIAL_COOLDOWN_MS, 2));
        assert!(h.try_mark_bounded(pid(1), REDIAL_COOLDOWN_MS + 1, 2));
        // active cooldowns survive unrelated inserts at capacity
        assert!(h.try_mark_bounded(pid(2), REDIAL_COOLDOWN_MS + 1, 2));
        assert!(!h.try_mark_bounded(pid(3), REDIAL_COOLDOWN_MS + 2, 2));
        assert!(!h.try_mark_bounded(pid(1), REDIAL_COOLDOWN_MS + 2, 2));
        assert!(!h.try_mark_bounded(pid(2), REDIAL_COOLDOWN_MS + 2, 2));
        // once they expire, they are released to make room
        let later = 2 * REDIAL_COOLDOWN_MS + 2;
        assert!(h.try_mark_bounded(pid(3), later, 2));
        assert_eq!(h.len(), 1);
    }

    #[test]
    fn backoff_doubles_to_a_ceiling_with_bounded_jitter() {
        assert_eq!(dial_backoff(0, 0), DIAL_FIRST);
        assert_eq!(dial_backoff(1, 0), DIAL_FIRST * 2);
        assert_eq!(dial_backoff(40, 0), DIAL_LAST);
        assert_eq!(dial_backoff(40, 255), DIAL_LAST + DIAL_LAST / 4);
        assert!(dial_backoff(0, 128) > DIAL_FIRST && dial_backoff(0, 128) < DIAL_FIRST * 5 / 4);
    }
}

#[cfg(test)]
mod tests {
    /// a node found by a discv5 lookup is dialed at its ENR address with its node id; one whose
    /// `eth` fork id the filter refuses is not; a record without `eth` follows the filter's answer
    /// for `None`.
    #[test]
    fn discv5_lookup_results_become_dial_targets_unless_eth_is_refused() {
        use xone_net::eth::StatusForkId;
        let sk = SecretKey::from_slice(&[5u8; 32]).unwrap();
        let mut kb = sk.secret_bytes();
        let ck = CombinedKey::secp256k1_from_bytes(&mut kb).unwrap();
        let fork = StatusForkId {
            hash: [1, 2, 3, 4],
            next: 9,
        };
        let build = |eth: bool| {
            let mut b = discv5::Enr::builder();
            b.ip4("203.0.113.7".parse().unwrap())
                .tcp4(30303)
                .udp4(30301);
            if eth {
                b.add_value_rlp("eth", xone_net::discv4::enr_eth_value(fork).into());
            }
            b.build(&ck).unwrap()
        };
        let want = (
            xone_net::rlpx::peer_id(&sk),
            "203.0.113.7:30303".parse().unwrap(),
        );
        assert_eq!(
            v5_dial_target(&build(true), |e| e == Some(fork)),
            Some(want)
        );
        assert_eq!(
            v5_dial_target(&build(true), |e| e != Some(fork)),
            None,
            "refused fork id"
        );
        assert_eq!(v5_dial_target(&build(false), |e| e.is_none()), Some(want));
    }

    use super::*;
    use crate::config::P2p;

    /// an `enr:` boot record seeds discv5 and is dialled at its TCP address; an enode URL
    /// is unchanged; a bad record is refused at start.
    #[test]
    fn enr_bootnodes_seed_discv5_and_dial_tcp() {
        let sk = SecretKey::from_slice(&[7u8; 32]).unwrap();
        let mut kb = sk.secret_bytes();
        let ck = CombinedKey::secp256k1_from_bytes(&mut kb).unwrap();
        let mut b = discv5::Enr::builder();
        b.ip4("203.0.113.9".parse().unwrap())
            .tcp4(30303)
            .udp4(30301);
        let text = b.build(&ck).unwrap().to_base64();
        let (enode, enr) = parse_boot(&text).unwrap();
        let enode = enode.unwrap();
        assert_eq!(
            enode.id,
            alloy_primitives::hex::encode(xone_net::rlpx::peer_id(&sk))
        );
        assert_eq!(
            (enode.host.as_str(), enode.port, enode.discport),
            ("203.0.113.9", 30303, Some(30301))
        );
        assert_eq!(enr.unwrap().to_base64(), text);

        let mut b = discv5::Enr::builder();
        b.ip4("203.0.113.9".parse().unwrap()).udp4(30301);
        let (enode, enr) = parse_boot(&b.build(&ck).unwrap().to_base64()).unwrap();
        assert!(enode.is_none(), "no TCP address: discv5 seed only");
        assert!(enr.is_some());

        let url = format!("enode://{ID}@1.2.3.4:30303");
        let (enode, enr) = parse_boot(&url).unwrap();
        assert_eq!(enode.unwrap().to_string(), url);
        assert!(enr.is_none());
        assert!(parse_boot("enr:-not-a-record").is_err());
    }

    /// discv5 starts by itself with `--discovery.v4=false` or an `enr:` boot record.
    #[test]
    fn discv5_starts_for_v4_off_or_enr_boots() {
        let g = B256::ZERO;
        let mut p = P2p::default();
        assert!(!discv5_on(&p, 51, g));
        p.discv4 = false;
        assert!(discv5_on(&p, 51, g));
        p.discv4 = true;
        p.bootnodes = vec!["enr:-x".into()];
        assert!(discv5_on(&p, 51, g));
        p.no_discover = true;
        assert!(!discv5_on(&p, 51, g), "--nodiscover wins");
    }

    const ID: &str = "8d7c5b2a8b3a0dbfe1d1e4c05b1c4a3b0c1e9d7f2a3b4c5d6e7f8091a2b3c4d58d7c5b2a8b3a0dbfe1d1e4c05b1c4a3b0c1e9d7f2a3b4c5d6e7f8091a2b3c4d5";

    #[test]
    fn dns_discovery_defaults_to_ethdisco_on_ethereum_only() {
        let hoodi = xone_chainspec::EthereumNetwork::Hoodi;
        let (id, g) = (hoodi.chain_id(), hoodi.official_genesis_hash());
        let on = P2p {
            max_peers: 50,
            ..P2p::default()
        };
        assert_eq!(
            dns_urls(&on, id, g),
            vec!["enrtree://AKA3AM6LPBYEUDMVNU3BSVQJ5AD45Y7YPOHJLEF6W26QOE4VTUDPE@all.hoodi.ethdisco.net"]
        );
        let own = P2p {
            discovery_dns: vec!["enrtree://X@nodes.example.org".into()],
            ..on.clone()
        };
        assert_eq!(dns_urls(&own, id, g), own.discovery_dns);
        let off = P2p {
            discovery_dns: vec!["none".into()],
            ..on.clone()
        };
        assert!(dns_urls(&off, id, g).is_empty());
        let nodisc = P2p {
            no_discover: true,
            ..on.clone()
        };
        assert!(dns_urls(&nodisc, id, g).is_empty());
        // XDC unchanged: mainnet and Apothem keep DNS discovery opt-in.
        for n in [
            xone_chainspec::Network::Mainnet,
            xone_chainspec::Network::Apothem,
        ] {
            let spec = n.spec();
            let g = n.genesis().unwrap().hash(&spec).unwrap();
            assert!(dns_urls(&on, spec.chain_id, g).is_empty());
        }
    }

    #[test]
    fn discv5_defaults_on_for_ethereum_only() {
        let hoodi = xone_chainspec::EthereumNetwork::Hoodi;
        let (id, g) = (hoodi.chain_id(), hoodi.official_genesis_hash());
        let on = P2p {
            max_peers: 50,
            ..P2p::default()
        };
        assert!(discv5_on(&on, id, g));
        assert!(!discv5_on(
            &P2p {
                no_discover: true,
                ..on.clone()
            },
            id,
            g
        ));
        assert!(!discv5_on(
            &P2p {
                max_peers: 0,
                ..on.clone()
            },
            id,
            g
        ));
        let n = xone_chainspec::Network::Mainnet;
        let xg = n.genesis().unwrap().hash(&n.spec()).unwrap();
        assert!(!discv5_on(&on, 50, xg));
        assert!(discv5_on(&P2p { discv5: true, ..on }, 50, xg));
    }

    /// a proxy-only node probes no NAT unless `--nat` asks for it.
    #[test]
    fn audit_gap1319_proxy_only_nodes_probe_no_nat() {
        let proxy = |nat: Option<&str>| P2p {
            onlynet: "proxy".into(),
            ..p2p(None, nat, None)
        };
        assert_eq!(nat_for(&proxy(None)), Ok(Nat::None));
        assert_eq!(nat_for(&proxy(Some("upnp"))), Ok(Nat::Upnp));
        assert_eq!(nat_for(&proxy(Some("any"))), Ok(Nat::Auto));
        assert_eq!(nat_for(&p2p(None, None, None)), Ok(Nat::Auto));
    }

    /// discv5 keeps only ENRs whose addresses are all inside --netrestrict.
    #[test]
    fn audit_gap1318_discv5_enrs_outside_netrestrict_are_refused() {
        let key = CombinedKey::secp256k1_from_bytes(&mut [7u8; 32]).unwrap();
        let enr = |v4: Option<[u8; 4]>, v6: Option<std::net::Ipv6Addr>| {
            let mut b = discv5::Enr::builder();
            if let Some(ip) = v4 {
                b.ip4(ip.into()).udp4(30303);
            }
            if let Some(ip) = v6 {
                b.ip6(ip).udp6(30303);
            }
            b.build(&key).unwrap()
        };
        let r: xone_net::netrestrict::NetRestrict = "10.0.0.0/8".parse().unwrap();
        let inside = enr(Some([10, 1, 2, 3]), None);
        let outside = enr(Some([192, 0, 2, 1]), None);
        let mixed = enr(Some([10, 1, 2, 3]), Some("2001:db8::1".parse().unwrap()));
        let bare = enr(None, None);
        assert!(v5_enr_allowed(Some(&r), &inside));
        // the tick sweep names exactly the entries outside the networks
        let gone = v5_outside(
            &r,
            &[inside.clone(), outside.clone(), mixed.clone(), bare.clone()],
        );
        assert_eq!(
            gone,
            vec![outside.node_id(), mixed.node_id(), bare.node_id()]
        );
        assert!(!v5_enr_allowed(Some(&r), &outside));
        assert!(!v5_enr_allowed(Some(&r), &mixed));
        assert!(!v5_enr_allowed(Some(&r), &bare));
        assert!(v5_enr_allowed(None, &outside) && v5_enr_allowed(None, &bare));
    }

    fn p2p(addr: Option<&str>, nat: Option<&str>, disc: Option<u16>) -> P2p {
        P2p {
            addr: addr.map(str::to_owned),
            nat: nat.map(str::to_owned),
            discovery_port: disc,
            ..P2p::default()
        }
    }

    #[test]
    fn ipv4_defaults_are_unchanged() {
        let (tcp, udp, e) = endpoints(&P2p::default(), false, ID).unwrap();
        assert_eq!(tcp, "0.0.0.0:30303".parse().unwrap());
        assert_eq!(udp, Some("0.0.0.0:30303".parse().unwrap()));
        assert_eq!(e.to_string(), format!("enode://{ID}@127.0.0.1:30303"));
        let (tcp, _, _) = endpoints(&P2p::default(), true, ID).unwrap();
        assert_eq!(tcp, "127.0.0.1:30303".parse().unwrap());
        // separate TCP and UDP ports: the enode says so with discport
        let (tcp, udp, e) =
            endpoints(&p2p(None, Some("extip:1.2.3.4"), Some(30301)), false, ID).unwrap();
        assert_eq!((tcp.port(), udp.map(|u| u.port())), (30303, Some(30301)));
        assert_eq!(
            e.to_string(),
            format!("enode://{ID}@1.2.3.4:30303?discport=30301")
        );
        let nodisc = P2p {
            no_discover: true,
            ..P2p::default()
        };
        assert_eq!(endpoints(&nodisc, false, ID).unwrap().1, None);
    }

    #[test]
    fn ipv6_listeners_advertise_bracketed_enodes_that_parse_back() {
        let (tcp, udp, e) = endpoints(&p2p(Some("::1"), None, Some(30301)), false, ID).unwrap();
        assert_eq!(tcp, "[::1]:30303".parse().unwrap());
        assert_eq!(udp, Some("[::1]:30301".parse().unwrap()));
        let url = e.to_string();
        assert_eq!(url, format!("enode://{ID}@[::1]:30303?discport=30301"));
        assert_eq!(url.parse::<Enode>().unwrap(), e);
        // a wildcard listener advertises the extip, IPv6 too
        let (tcp, _, e) =
            endpoints(&p2p(Some("::"), Some("extip:2001:db8::7"), None), false, ID).unwrap();
        assert_eq!(tcp, "[::]:30303".parse().unwrap());
        assert_eq!(e.to_string(), format!("enode://{ID}@[2001:db8::7]:30303"));
        assert_eq!(e.to_string().parse::<Enode>().unwrap(), e);
        assert!(endpoints(&p2p(Some("nope"), None, None), false, ID).is_err());
        assert!(endpoints(&p2p(None, Some("extip:nope"), None), false, ID).is_err());
    }
}

#[cfg(test)]
mod peer_file_tests {
    use super::*;

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .map_or(0, |a| a.port())
    }

    fn key(b: u8) -> SecretKey {
        SecretKey::from_slice(&[b; 32])
            .unwrap_or_else(|_| SecretKey::from_slice(&[1; 32]).unwrap_or_else(|_| unreachable!()))
    }

    struct Node {
        svc: NetService,
        _events: tokio::sync::mpsc::Receiver<xone_net::peers::Event>,
    }

    fn node(dir: &Path, port: u16, k: SecretKey) -> Node {
        let mut cfg = Config {
            datadir: dir.to_owned(),
            ..Config::default()
        };
        cfg.p2p.port = port;
        cfg.p2p.no_discover = true;
        cfg.p2p.nat = Some("extip:127.0.0.1".into());
        let pc = PeersConfig::new("xone/test", 551, B256::ZERO);
        let (peers, events) = Peers::new(pc.clone(), k);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("runtime: {e}"));
        let mut svc = NetService::new(&cfg, rt, peers, k, &pc).unwrap_or_else(|e| panic!("{e}"));
        svc.start().unwrap_or_else(|e| panic!("{}", e.0));
        Node {
            svc,
            _events: events,
        }
    }

    fn wait_connected(n: &Node, to: PeerId) -> bool {
        for _ in 0..100 {
            if n.svc.h.peers.peer_ids().contains(&to) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    }

    #[test]
    fn dns_endpoints_make_no_redial_jobs_and_leave_room_for_admin_add_peer() {
        let root = std::env::temp_dir().join(format!("xone-dnsdial-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::create_dir_all(&root);
        let mut cfg = Config {
            datadir: root.clone(),
            ..Config::default()
        };
        cfg.p2p.port = free_port();
        cfg.p2p.nat = Some("extip:127.0.0.1".into());
        cfg.p2p.peers_nopersist = true;
        let k = key(0x35);
        let pc = PeersConfig::new("xone/test", 551, B256::ZERO);
        let (peers, _events) = Peers::new(pc.clone(), k);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("runtime: {e}"));
        let svc = NetService::new(&cfg, rt, peers, k, &pc).unwrap_or_else(|e| panic!("{e}"));
        let closed = free_port();
        let enode = |i: u32| {
            let mut b = [0x11u8; 32];
            b[..4].copy_from_slice(&i.to_be_bytes());
            let sk = secp256k1::SecretKey::from_slice(&b).unwrap_or_else(|e| panic!("{e}"));
            Enode {
                id: alloy_primitives::hex::encode(xone_net::rlpx::peer_id(&sk)),
                host: "127.0.0.1".into(),
                port: closed,
                discport: None,
            }
        };
        let eps: Vec<Enode> = (0..2000).map(enode).collect();
        // one pass dials at most DNS_DIALS_PER_PASS, from a moving offset
        let first = dns_pick(&eps, &[], 50, 0);
        assert_eq!(first.len(), DNS_DIALS_PER_PASS.min(50));
        assert_ne!(dns_pick(&eps, &[], 50, 1)[0], first[0]);
        assert!(dns_pick(&eps, &[], 0, 0).is_empty());
        let skip = peer_id(&first[0]).unwrap_or_else(|e| panic!("{e}"));
        assert!(!dns_pick(&eps, &[skip], 50, 0).contains(&first[0]));
        let h = svc.h.clone();
        for pass in 0..3 {
            let (h2, eps) = (h.clone(), eps.clone());
            h.block_on(async move { h2.dns_dial_pass(eps, pass).await });
        }
        // no redial job is left behind, and admin_addPeer still has every slot
        assert!(h
            .dials
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty());
        assert!(h.add_peer(&enode(9999), false).is_ok());
        drop(svc);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn maxpeers_zero_binds_nothing_and_dials_nobody() {
        let root = std::env::temp_dir().join(format!("xone-maxpeers0-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::create_dir_all(&root);
        let k = key(0x33);
        // a static peer that must not be dialled
        let peer = Enode {
            id: alloy_primitives::hex::encode(xone_net::rlpx::peer_id(&key(0x44))),
            host: "127.0.0.1".into(),
            port: free_port(),
            discport: None,
        };
        let _ = std::fs::write(root.join("static-nodes.json"), format!("[\"{peer}\"]"));
        let port = free_port();
        let mut cfg = Config {
            datadir: root.clone(),
            ..Config::default()
        };
        cfg.p2p.port = port;
        cfg.p2p.max_peers = 0;
        cfg.p2p.nat = Some("extip:127.0.0.1".into());
        let pc = PeersConfig::new("xone/test", 551, B256::ZERO);
        let (peers, _events) = Peers::new(pc.clone(), k);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("runtime: {e}"));
        let mut svc = NetService::new(&cfg, rt, peers, k, &pc).unwrap_or_else(|e| panic!("{e}"));
        svc.start().unwrap_or_else(|e| panic!("{}", e.0));
        // neither the TCP nor the UDP port is taken
        assert!(std::net::TcpListener::bind(("0.0.0.0", port)).is_ok());
        assert!(std::net::UdpSocket::bind(("0.0.0.0", port)).is_ok());
        // no dial job and no task, and admin_addPeer is refused
        assert!(svc
            .h
            .dials
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty());
        assert!(svc
            .h
            .tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty());
        assert!(svc.h.add_peer(&peer, false).is_err());
        svc.stop();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_restart_with_no_bootnodes_reconnects_from_the_peer_table() {
        let root = std::env::temp_dir().join(format!("xone-peertable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (da, db) = (root.join("a"), root.join("b"));
        let _ = std::fs::create_dir_all(&da);
        let _ = std::fs::create_dir_all(&db);
        let (ka, kb) = (key(0x11), key(0x22));
        let (pa, pb) = (free_port(), free_port());
        let b = node(&db, pb, kb);
        let idb = xone_net::rlpx::peer_id(&kb);
        // first start: B is a static peer of A
        let static_nodes = da.join("static-nodes.json");
        let _ = std::fs::write(
            &static_nodes,
            format!(
                "[\"enode://{}@127.0.0.1:{pb}\"]",
                alloy_primitives::hex::encode(idb)
            ),
        );
        let mut a = node(&da, pa, ka);
        assert!(wait_connected(&a, idb), "first connection");
        a.svc.stop();
        let table =
            std::fs::read_to_string(da.join("peers.json")).unwrap_or_else(|_| String::new());
        assert!(
            table.contains(&alloy_primitives::hex::encode(idb)),
            "{table}"
        );

        // second start: no static, trusted or boot peers, only the table
        let _ = std::fs::remove_file(&static_nodes);
        let mut a2 = node(&da, free_port(), ka);
        assert!(wait_connected(&a2, idb), "reconnect from the peer table");
        a2.svc.stop();
        let mut b = b;
        b.svc.stop();
        let _ = std::fs::remove_dir_all(&root);
    }

    /// XDC-33: a static peer that goes away (a partition, a restart) is redialled by its job with no help from
    /// discovery, and comes back when it returns, after a failed round too. The backoff is bounded.
    #[test]
    fn audit_xdc33_a_static_peer_that_went_away_is_redialled_when_it_returns() {
        for fails in 0..40 {
            let d = dial_backoff(fails, 255);
            assert!(d <= DIAL_LAST + DIAL_LAST / 4, "{fails}: {d:?}");
            assert!(d >= DIAL_FIRST.min(dial_backoff(fails, 0)));
        }
        assert_eq!(dial_backoff(0, 0), DIAL_FIRST);
        let root = std::env::temp_dir().join(format!("xone-partition-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (da, db) = (root.join("a"), root.join("b"));
        let _ = std::fs::create_dir_all(&da);
        let _ = std::fs::create_dir_all(&db);
        let (ka, kb) = (key(0x31), key(0x32));
        let (pa, pb) = (free_port(), free_port());
        let mut b = node(&db, pb, kb);
        let idb = xone_net::rlpx::peer_id(&kb);
        let _ = std::fs::write(
            da.join("static-nodes.json"),
            format!(
                "[\"enode://{}@127.0.0.1:{pb}\"]",
                alloy_primitives::hex::encode(idb)
            ),
        );
        let mut a = node(&da, pa, ka);
        assert!(wait_connected(&a, idb), "first connection");
        // the partition: B is gone for longer than one redial round, so one dial fails
        b.svc.stop();
        let gone = (0..200).any(|_| {
            let g = !a.svc.h.peers.peer_ids().contains(&idb);
            if !g {
                std::thread::sleep(Duration::from_millis(100));
            }
            g
        });
        assert!(gone, "A sees the session end");
        std::thread::sleep(Duration::from_secs(8));
        let b2 = node(&db, pb, kb);
        let back = (0..300).any(|_| {
            let c = a.svc.h.peers.peer_ids().contains(&idb);
            if !c {
                std::thread::sleep(Duration::from_millis(100));
            }
            c
        });
        assert!(back, "A redials B after the partition");
        a.svc.stop();
        let mut b2 = b2;
        b2.svc.stop();
        let _ = std::fs::remove_dir_all(&root);
    }

    /// a failed discovery bind in start_network leaves nothing half started.
    #[test]
    fn a_failed_start_network_rolls_back_and_a_retry_starts() {
        let root = std::env::temp_dir().join(format!("xone-netretry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::create_dir_all(&root);
        let k = key(0x61);
        let port = free_port();
        let mut cfg = Config {
            datadir: root.clone(),
            ..Config::default()
        };
        cfg.p2p.port = port;
        cfg.p2p.nat = Some("extip:127.0.0.1".into());
        // a configured target: `launch` adds it before the discovery bind fails
        cfg.p2p.bootnodes = vec![format!("enode://{}@127.0.0.1:1", "ab".repeat(64))];
        let pc = PeersConfig::new("xone/test", 551, B256::ZERO);
        let (peers, _events) = Peers::new(pc.clone(), k);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let mut svc = NetService::new(&cfg, rt, peers, k, &pc).unwrap();
        svc.start().unwrap_or_else(|e| panic!("{}", e.0));
        svc.h.stop_network().unwrap();
        // the aborted discovery task drops its socket on the runtime, shortly after the stop
        let mut hold = None;
        for _ in 0..50 {
            if let Ok(h) = std::net::UdpSocket::bind(("0.0.0.0", port)) {
                hold = Some(h);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let hold = hold.expect("the UDP port is released by stop_network");
        assert!(svc.h.start_network().is_err(), "the UDP port is taken");
        assert!(svc.h.start_network().is_err(), "the UDP port is taken");
        assert!(!svc.h.online(), "a failed start leaves the network stopped");
        assert_eq!(
            svc.h.lifecycle.lock().unwrap().len(),
            1,
            "failed starts park the target once"
        );
        let tcp_free = (0..50).any(|_| {
            let ok = std::net::TcpListener::bind(("0.0.0.0", port)).is_ok();
            if !ok {
                std::thread::sleep(Duration::from_millis(50));
            }
            ok
        });
        assert!(tcp_free, "the TCP listener is released");
        drop(hold);
        svc.h.start_network().unwrap_or_else(|e| panic!("{e}"));
        assert!(svc.h.online());
        assert_ne!(svc.h.discovery_port.load(Ordering::Relaxed), 0);
        svc.stop();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn stop_and_start_network_drops_peers_keeps_the_peer_file_and_rebinds() {
        let root = std::env::temp_dir().join(format!("xone-netpause-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (da, db) = (root.join("a"), root.join("b"));
        let _ = std::fs::create_dir_all(&da);
        let _ = std::fs::create_dir_all(&db);
        let (ka, kb) = (key(0x51), key(0x52));
        let (pa, pb) = (free_port(), free_port());
        let b = node(&db, pb, kb);
        let idb = xone_net::rlpx::peer_id(&kb);
        let _ = std::fs::write(
            da.join("static-nodes.json"),
            format!(
                "[\"enode://{}@127.0.0.1:{pb}\"]",
                alloy_primitives::hex::encode(idb)
            ),
        );
        let a = node(&da, pa, ka);
        assert!(wait_connected(&a, idb), "connected before pause");
        assert!(a.svc.h.online());
        a.svc.h.stop_network().unwrap_or_else(|e| panic!("{e}"));
        assert!(!a.svc.h.online());
        assert!(a.svc.h.peers.peer_ids().is_empty(), "sessions are dropped");
        assert!(
            a.svc
                .h
                .add_peer(
                    &Enode {
                        id: alloy_primitives::hex::encode(idb),
                        host: "127.0.0.1".into(),
                        port: pb,
                        discport: None,
                    },
                    false
                )
                .is_err(),
            "dials are cancelled while paused"
        );
        // the listen port is released
        assert!(std::net::TcpListener::bind(("127.0.0.1", pa)).is_ok());
        let table = std::fs::read_to_string(da.join("peers.json")).unwrap_or_default();
        assert!(
            table.contains(&alloy_primitives::hex::encode(idb)),
            "peer file kept: {table}"
        );
        a.svc.h.start_network().unwrap_or_else(|e| panic!("{e}"));
        // a peer added at runtime keeps its redial job across a stop and a start
        let kc = key(0x53);
        let runtime = Enode {
            id: alloy_primitives::hex::encode(xone_net::rlpx::peer_id(&kc)),
            host: "127.0.0.1".into(),
            port: free_port(),
            discport: None,
        };
        a.svc.h.add_peer(&runtime, false).unwrap();
        a.svc.h.stop_network().unwrap();
        // the aborted accept loop releases the port on its next poll
        for _ in 0..50 {
            if std::net::TcpListener::bind(("127.0.0.1", pa)).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        a.svc.h.start_network().unwrap();
        let dials = a.svc.h.dials.lock().unwrap();
        assert!(
            dials.contains_key(&xone_net::rlpx::peer_id(&kc)),
            "runtime peer redialled"
        );
        assert!(dials.contains_key(&idb), "static peer redialled");
        drop(dials);
        assert!(a.svc.h.online());
        assert!(wait_connected(&a, idb), "reconnected after start");
        let mut a = a;
        a.svc.stop();
        let mut b = b;
        b.svc.stop();
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test: a panic is the failure report
mod allowlist_tests {
    use super::*;

    fn en(b: u8) -> Enode {
        format!(
            "enode://{}@127.0.0.1:30303",
            alloy_primitives::hex::encode([b; 64])
        )
        .parse()
        .unwrap()
    }

    #[test]
    fn file_must_exist_and_cover_static_and_trusted_nodes() {
        let dir = std::env::temp_dir().join(format!("xone-allow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("allowed.json");
        assert!(allowlist(&file, &[]).is_err(), "missing file");
        let list = format!(
            "[\"enode://{}@10.0.0.1:30303\"]",
            alloy_primitives::hex::encode([1u8; 64])
        );
        std::fs::write(&file, list).unwrap();
        let ids = allowlist(&file, &[(en(1), true), (en(2), false)]).unwrap();
        assert_eq!(ids, vec![peer_id(&en(1)).unwrap()]);
        let e = allowlist(&file, &[(en(2), true)]).unwrap_err();
        assert!(e.contains("not in the allowlist"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn toml_lists_and_atomic_rewrites_round_trip() {
        let dir = std::env::temp_dir().join(format!("xone-allow-toml-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("allowed.toml");
        let url = format!(
            "enode://{}@10.0.0.1:30303",
            alloy_primitives::hex::encode([3u8; 64])
        );
        std::fs::write(&file, format!("nodes = [\"{url}\"]")).unwrap();
        let (urls, ids) = load_allowlist(&file, &[]).unwrap();
        assert_eq!(urls, vec![url.clone()]);
        assert_eq!(ids.len(), 1);

        let key = secp256k1::SecretKey::from_slice(&[4u8; 32]).unwrap();
        let peers = Peers::new(PeersConfig::new("t", 1, B256::ZERO), key).0;
        let ctl = AllowCtl {
            path: dir.join("allowed.json"),
            reserved: vec![],
            urls: std::sync::Mutex::new(urls),
            disc: std::sync::Arc::new(std::sync::RwLock::new(None)),
        };
        let more = format!(
            "enode://{}@10.0.0.2:30303",
            alloy_primitives::hex::encode([9u8; 64])
        );
        let out = ctl.add(&peers, std::slice::from_ref(&more)).unwrap();
        assert_eq!(out.len(), 2);
        let text = std::fs::read_to_string(&ctl.path).unwrap();
        assert!(text.contains("10.0.0.2"), "{text}");
        assert_eq!(peers.allowlist().unwrap().len(), 2);
        let dropped = ctl.remove(&peers, std::slice::from_ref(&more)).unwrap();
        assert_eq!(dropped.len(), 1);
        assert_eq!(peers.allowlist().unwrap().len(), 1);
        let reserved = en(3);
        let ctl2 = AllowCtl {
            path: dir.join("allowed2.json"),
            reserved: vec![reserved.clone()],
            urls: std::sync::Mutex::new(vec![reserved.to_string()]),
            disc: std::sync::Arc::new(std::sync::RwLock::new(None)),
        };
        let e = ctl2.remove(&peers, &[reserved.to_string()]).unwrap_err();
        assert!(e.contains("not in the allowlist"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod nat_tests {
    use super::*;

    #[test]
    fn nat_values() {
        assert_eq!(parse_nat(None), Ok(Nat::Auto));
        assert_eq!(parse_nat(Some("any")), Ok(Nat::Auto));
        assert_eq!(parse_nat(Some("none")), Ok(Nat::None));
        assert_eq!(
            parse_nat(Some("extip:203.0.113.7")),
            Ok(Nat::ExtIp([203, 0, 113, 7].into()))
        );
        assert_eq!(parse_nat(Some("upnp")), Ok(Nat::Upnp));
        assert_eq!(parse_nat(Some("pmp")), Ok(Nat::Pmp { gateway: None }));
        assert_eq!(
            parse_nat(Some("pmp:192.168.0.1")),
            Ok(Nat::Pmp {
                gateway: Some("192.168.0.1".parse().unwrap())
            })
        );
        for bad in ["extip:nope", "pmp:nope", "stun", "ANY"] {
            assert!(parse_nat(Some(bad)).is_err(), "{bad}");
        }
    }
}

#[cfg(test)]
mod partial_start_tests {
    use super::*;

    /// a UDP bind failure after the TCP listener is up fails the start, and the stop that
    /// follows releases the TCP port and every task, so a retry can bind the same endpoints.
    #[test]
    fn a_failed_udp_bind_releases_the_tcp_listener() {
        let root = std::env::temp_dir().join(format!("xone-partial-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::create_dir_all(&root);
        let k = SecretKey::from_slice(&[0x55; 32]).unwrap_or_else(|e| panic!("{e}"));
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .map_or(0, |a| a.port());
        // the discovery port is taken: the UDP bind fails after TCP is listening
        let udp_taken = std::net::UdpSocket::bind("0.0.0.0:0").unwrap_or_else(|e| panic!("{e}"));
        let mut cfg = Config {
            datadir: root.clone(),
            ..Config::default()
        };
        cfg.p2p.port = port;
        cfg.p2p.discovery_port = udp_taken.local_addr().ok().map(|a| a.port());
        cfg.p2p.nat = Some("extip:127.0.0.1".into());
        cfg.p2p.peers_nopersist = true;
        let pc = PeersConfig::new("xone/test", 551, B256::ZERO);
        let (peers, _events) = Peers::new(pc.clone(), k);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("runtime: {e}"));
        let mut svc = NetService::new(&cfg, rt, peers, k, &pc).unwrap_or_else(|e| panic!("{e}"));
        let e = svc.start().err().map(|e| e.0).unwrap_or_default();
        assert!(e.contains("discovery listen"), "{e}");
        svc.stop();
        // the TCP port is free again
        assert!(std::net::TcpListener::bind(("0.0.0.0", port)).is_ok());
        assert!(svc
            .h
            .tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty());
        drop(udp_taken);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_new_nodekey_is_0600_and_a_bad_one_is_an_error_not_replaced() {
        let root = std::env::temp_dir().join(format!("xone-nodekey-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let k = load_or_create_key(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let m = std::fs::metadata(root.join("nodekey")).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o600);
            let d = std::fs::metadata(&root).unwrap();
            assert_eq!(
                d.permissions().mode() & 0o777,
                0o700,
                "a new datadir is 0700"
            );
        }
        assert_eq!(load_or_create_key(&root).unwrap(), k);
        for bad in [&b"\xff\xfe not utf-8"[..], b"zz not hex"] {
            std::fs::write(root.join("nodekey"), bad).unwrap();
            assert!(load_or_create_key(&root).is_err());
            assert_eq!(std::fs::read(root.join("nodekey")).unwrap(), bad);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let nk = root.join("nodekey");
            let text = alloy_primitives::hex::encode(k.secret_bytes());
            // a geth `LoadECDSA` file: 64 hex digits and a line break
            std::fs::write(&nk, format!("{text}\n")).unwrap();
            assert_eq!(load_or_create_key(&root).unwrap(), k);
            // wider than 0600: refused, not loaded, not replaced
            std::fs::set_permissions(&nk, std::fs::Permissions::from_mode(0o644)).unwrap();
            let e = load_or_create_key(&root).unwrap_err();
            assert!(e.contains("chmod 600"), "{e}");
            // an empty key left by a crash before the write never held an identity: replaced
            std::fs::write(&nk, b"").unwrap();
            std::fs::set_permissions(&nk, std::fs::Permissions::from_mode(0o600)).unwrap();
            let fresh = load_or_create_key(&root).unwrap();
            assert_ne!(fresh, k);
            assert_eq!(load_or_create_key(&root).unwrap(), fresh);
            assert_eq!(
                std::fs::read_dir(&root).unwrap().count(),
                1,
                "no temporary file left"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod discv5_pong_tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// Hive discv5 PingMultiIP: one node key pings from two source addresses, and each PONG names
    /// the address that PING came from. A failure of that Hive test with the bridge gateway as the
    /// PONG address points at the harness NAT rewriting the source (ethereum/hive#1535).
    #[test]
    fn discv5_pong_names_the_source_address_of_each_ping() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let port = sock.local_addr().unwrap().port();
            let bind = Discv5Bind {
                boots: Vec::new(),
                discv4: false,
                key: SecretKey::from_slice(&[7u8; 32]).unwrap(),
                advertised: Enode {
                    id: String::new(),
                    host: "127.0.0.1".into(),
                    port,
                    discport: None,
                },
                tcp: port,
                restrict: None,
            };
            let (node, _events) = start_discv5(sock, &bind, port).await.unwrap();
            let target = node.local_enr();
            for ip in [Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3)] {
                let s = Arc::new(UdpSocket::bind((ip, 0)).await.unwrap());
                let from = s.local_addr().unwrap();
                // the same key on both addresses, as the Hive test does
                let mut kb = [9u8; 32];
                let key = CombinedKey::secp256k1_from_bytes(&mut kb).unwrap();
                let mut b = discv5::Enr::builder();
                b.ip4(ip).udp4(from.port());
                let enr = b.build(&key).unwrap();
                let listen = ListenConfig::FromSockets {
                    ipv4: Some(s),
                    ipv6: None,
                };
                let mut client = Discv5::new(enr, key, ConfigBuilder::new(listen).build()).unwrap();
                client.start().await.unwrap();
                let pong =
                    tokio::time::timeout(Duration::from_secs(10), client.send_ping(target.clone()))
                        .await
                        .expect("PONG within 10 s")
                        .expect("PONG");
                assert_eq!(
                    pong.ip,
                    IpAddr::V4(ip),
                    "PONG address for a PING from {from}"
                );
                assert_eq!(pong.port, from.port(), "PONG port for a PING from {from}");
                client.shutdown();
            }
        });
    }
}
