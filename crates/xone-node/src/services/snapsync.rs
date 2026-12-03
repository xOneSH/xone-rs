//! `--syncmode snap`: an empty datadir is filled from peers at a pivot block and installed
//! through the snapshot install path, then the node starts as an anchored node and executes from
//! pivot + 1 (`spec/snap/pivot.md`, `spec/bootstrap/snap-install.md`).
//!
//! In order, each step verified before the next:
//!
//! 1. Peers: the node's own net service on its own runtime. State comes from a peer that shares
//!    snap/1 (geth-XDC included: the store is keyed by hash like snap/1, no preimages are needed);
//!    until one connects the sync waits ([`until_snap_peer`]), never a fall back to full sync.
//! 2. Pivot: the head of the best snap/1 peer minus 64 (geth `fsMinFullBlocks`,
//!    `eth/downloader/downloader.go`), lowered to the first block whose anchor proof verifies
//!    (`verify_anchor`: the epoch-switch header's masternodes certify the pivot by the 3-chain).
//!    The switch header is pinned by the operator's pins file, or by the majority of at least two peers
//!    that serve the same header for its number; a majority against it is [`SnapSyncError::Disputed`].
//! 3. The header window and the records (bodies and receipts) of `plan_at(pivot)`, linked down from
//!    the anchor and checked against their headers (`BodyVerifier`).
//! 4. The candidate pool of every gap block of the plan, from the 0x88 account and storage at that
//!    block's state root, each range proven (`xone_snap::client::account_at`).
//! 5. The pivot state (`xone_snap::client::sync`: ranges with proofs, codes by hash, heal, root),
//!    then the state root rebuilt from the hashed rows. When the peers' state window leaves the
//!    pivot ("no data"), steps 2 to 5 run again for a fresh pivot over the downloaded state
//!    ([`repivot`]).
//! 6. `snapshot::install`: the state checkpoint, then `Store::install_snapshot` in one commit.
//!
//! Account ranges are split across snap/1 peers and fetched together; a stop or a crash before the
//! install starts again from the durable per-range cursors (or from nothing if the datadir is still empty).
//! A persisted
//! `StateStore` when a network's state outgrows memory. A move fetches the header window and the gap
//! pools again; cache them when a network needs many moves.

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    path::Path,
    time::{Duration, Instant},
};

use super::{
    gaprpc,
    snapflight::{Cand, Sched},
};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rlp::Decodable;
use tokio::{runtime::Handle, sync::mpsc::Receiver, time::timeout};
use xone_chainspec::{ChainSpec, Genesis};
use xone_consensus::{
    chain::signed_hash,
    v1::checkpoint::addresses,
    v2::{epoch_switch, gap_snapshot},
    verify::{Body, BodyVerifier, Receipt},
};
use xone_executor::{try_apply_bal_block, BalRefuse, LiveState};
use xone_net::{
    eth::{BlockBody, GetHeaders, Message as Eth, Origin, Raw},
    peers::{Event, PeerSnapshot, Peers},
    rlpx::{PeerId, Sub},
};
use xone_primitives::Header;
use xone_snap::{
    client::{self, Backend, Fault, PeerError, PeerSource, StateStore, SyncError},
    codec::Message as Snap,
    preimage::{self, GetPreimages},
    witness,
};
use xone_state::{system_contracts::validator_0x88, Account, StateRead};
use xone_sync::{
    bootstrap::{
        header_pool,
        manifest::{build_anchor, parse_pins, Side, SignRow},
        minimal::SNAP_SERVE_DEPTH,
        plan_at, verify_anchor, Anchor, AnchorError, Class, Context,
    },
    store::{Block, Install, Record, StateRows, Store},
};

use super::{
    chain::to_body,
    core::{now, RETENTION},
    from_wire,
    net::{load_or_create_key, NetService},
    short, store,
};
use crate::{
    config::Config,
    lifecycle::{Service, Shutdown},
};

/// geth `fsMinFullBlocks` (`eth/downloader/downloader.go`): the pivot stands this far below the head.
pub const PIVOT_DEPTH: u64 = 64;
/// Blocks below the first candidate searched for a pivot whose anchor verifies.
const PIVOT_SEARCH: u64 = 64;
/// How long to wait for peers before giving up.
const PEER_WAIT: Duration = Duration::from_secs(120);
const ETH_TIMEOUT: Duration = Duration::from_secs(15);
/// A server builds its snapshot of a root on the first request for it.
const SNAP_TIMEOUT: Duration = Duration::from_secs(120);
/// Headers and bodies per request (the xOne server's caps, `chain.rs`).
const HEADERS: u64 = 192;
const BODIES: usize = 128;

#[derive(Debug, thiserror::Error)]
pub enum SnapSyncError {
    #[error("stopped before the install; the datadir is still empty")]
    Stopped,
    /// XDC mainnet takes the trust root of the pivot from the operator only.
    #[error("XDC mainnet snap sync needs --snap.pins <file>: one line `<number> <0x hash>` with the most recent epoch-switch block, read from a node or explorer you trust just before the start (docs/ops/snapshot.md, \"Trust: the pins file\"). Without a pin, use --syncmode full or `xone snapshot import --pins`")]
    PinsRequired,
    /// a pins file with no entries is no trust root.
    #[error("XDC mainnet snap sync: the --snap.pins file has no entries (only blank, comment or `chunk` lines); add one line `<number> <0x hash>` with the most recent epoch-switch block, read from a node or explorer you trust (docs/ops/snapshot.md, \"Trust: the pins file\")")]
    PinsEmpty,
    #[error("no peer after {0:?}")]
    NoPeers(Duration),
    #[error("no peer serves snap/1 after {0:?}: snap sync needs one, refusing (not falling back to full sync)")]
    NoSnap(Duration),
    #[error("peer {peer}: {why}")]
    Peer { peer: String, why: String },
    #[error("no pivot within {PIVOT_SEARCH} blocks below {from} has a verified anchor: {last}")]
    NoPivot { from: u64, last: String },
    #[error("anchor of block {0}: {1}")]
    Anchor(u64, AnchorError),
    /// The pivot is past the newest pinned epoch and the pins file was not refreshed: the sync stops
    /// instead of going on unverified. The text tells the operator what to do.
    #[error("{0}")]
    PinsStale(String),
    #[error(
        "switch header {number}: {have} peer(s) serve {hash}, {need} needed (or pass --snap.pins)"
    )]
    Witnesses {
        number: u64,
        hash: B256,
        have: usize,
        need: usize,
    },
    #[error("switch header {number}: peer {peer} serves {theirs}, others {ours}; refusing")]
    Disputed {
        number: u64,
        peer: String,
        ours: B256,
        theirs: B256,
    },
    #[error("--snap.pins {0}")]
    Pins(String),
    /// The peer's chain below the pivot is not the required one (`--eth.requiredblocks`).
    #[error("{0}: the chain of the pivot is on another branch")]
    RequiredBlock(#[from] xone_chainspec::RequiredBlockMismatch),
    /// A required height could not be checked, and that is a fault of the peers asked, not
    /// proof of another branch: the height lies inside the downloaded headers but the source's run
    /// lacks it, or it lies below them, no peer serves it, and no second peer confirms the
    /// source's chain. The source cools down, another is tried, and the retries end with the
    /// pivot wait ([`PIVOT_WAIT`]). See [`check_required_run`].
    #[error("required block {number} could not be checked: {why}")]
    RequiredMissing { number: u64, why: &'static str },
    #[error("block {number}: {why}")]
    Block { number: u64, why: String },
    #[error(
        "the pivot {0} is a V1 block or its gap pools are V1 lists: snap sync starts on V2 only"
    )]
    V1(u64),
    #[error("gap block {number}: {why}")]
    Gap { number: u64, why: String },
    /// the `--snap.gap-rpc` node answered that it has no state at the gap block (a pruned
    /// node), on a network whose rules read the 0x88 candidate pool, so no header list can stand in.
    #[error("gap block {number} ({below} blocks below the head): the --snap.gap-rpc node {host} has no state at that block (a pruned node keeps only recent state; it answered: {why}). This network reads the 0x88 candidate pool at gap blocks, so a snap sync needs that state. Point --snap.gap-rpc at an archive node (geth --gcmode archive) or a node whose state history reaches {below} blocks back, or connect an xOne peer that holds it, or use --syncmode full")]
    GapRpcPruned {
        number: u64,
        below: u64,
        host: String,
        why: String,
    },
    #[error("gap block {number}: no source for its 0x88 state. Geth serves snap/1 only for recent state, so a geth-only peer set cannot supply it. Either connect an xOne peer (snap/1 serves it from its 4,096-block window) or pass --snap.gap-rpc <url> of any archive RPC that serves eth_getProof (every proof is verified against the header; the RPC is not trusted)")]
    GapSource { number: u64 },
    #[error("state: {0}")]
    State(#[from] SyncError),
    #[error("the account with key {0} holds more than 2^256 and no xOne peer (xpre/1) told its address; the executor needs the address of such an account, so this sync cannot continue")]
    WideAddress(B256),
    #[error("state root {got} rebuilt from the hashed rows, the pivot header says {want}")]
    Root { got: B256, want: B256 },
    #[error("{0}")]
    Io(String),
}

type R<T> = Result<T, SnapSyncError>;

struct Peer {
    version: u64,
    head: B256,
    /// The total difficulty of the Status, at `head` (saturated at `u64::MAX`).
    rank: u64,
    subs: Vec<Sub>,
    inbound: bool,
    /// When the Status arrived: the head can be at most this old.
    since: Instant,
}

/// the sessions of a finished snap sync, for the follower. geth refuses a new inbound
/// connection from an address that tried one in the last 30 s (`inboundThrottleTime`), so peers
/// closed at the install and dialled again at once stay away for up to 30 s.
pub struct Handover {
    pub rt: tokio::runtime::Runtime,
    pub peers: Peers,
    pub events: Receiver<Event>,
    /// A `Connected` event for each live session: the snap sync took the originals.
    pub live: Vec<Event>,
}

static HANDOVER: std::sync::Mutex<Option<Handover>> = std::sync::Mutex::new(None);

/// The sessions a snap sync of this process left for the follower, once.
pub fn take_handover() -> Option<Handover> {
    HANDOVER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
}

#[derive(Default)]
struct Counts {
    account_ranges: u64,
    storage_ranges: u64,
    byte_codes: u64,
    trie_nodes: u64,
    snap_bytes: u64,
}

struct Drv<'a> {
    h: Handle,
    view: super::snapview::Handle,
    peers: Peers,
    events: Receiver<Event>,
    known: BTreeMap<PeerId, Peer>,
    next_id: u64,
    stop: &'a Shutdown,
    /// Faults per peer: the source is the snap/1 peer with the fewest.
    faults: HashMap<PeerId, u32>,
    /// Peers whose pivot failed, not asked again before the instant.
    cooling: HashMap<PeerId, Instant>,
    n: Counts,
    /// The requests of the last `exchange_many`, by position, to find the peer each went to.
    shard_ids: Vec<u64>,
    /// Who gets which snap request: the queue, the deadlines, the peers' measured speeds.
    sched: Sched,
    /// The root of the last request: peers without data for it do not count as workers.
    root: Option<B256>,
    /// The last requests with their answers, shown with a proof fault.
    recent: VecDeque<(Snap, Snap)>,
    /// Answers taken from each peer, the empty ones among them, and their bytes.
    served: BTreeMap<PeerId, (u64, u64, u64)>,
    /// Where a proof fault writes that request and answer in full.
    dump: std::path::PathBuf,
    /// Set while the sync waits for its first snap/1 peer: discovery then looks for one harder.
    want_snap: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The pools of gap blocks already proven, by block and state root: a pivot that moves has the
    /// same gap blocks in its window again and its setup does not ask for them again.
    gap_pools: HashMap<(u64, B256), Vec<Address>>,
    /// the bodies, receipts and sign rows of the last pivot window by block hash, each
    /// already checked against its header: a pivot that moves asks only for the blocks it adds.
    window_kept: HashMap<B256, (Body, Vec<Bytes>, Vec<SignRow>)>,
    /// the switch headers already witnessed by the peers, and by whom: a pivot that moves
    /// under the same switch does not ask every peer for it again.
    witnessed: HashMap<(u64, B256), String>,
    /// the root of the pivot and the unix second from which geth peers may have dropped it
    /// ([`root_deadline`]); requests for it from then on are answered "no data" here, which moves
    /// the pivot at once instead of waiting for peers that went quiet on it.
    root_until: Option<(B256, u64)>,
    /// The root [`Self::root_until`] last moved away from.
    root_moved: Option<B256>,
}

/// Blocks before geth drops a pivot root at which the pivot moves: geth keeps
/// [`SNAP_SERVE_DEPTH`] layers, and a root whose block is older than that is answered empty, or
/// not at all by a peer still busy with an earlier request.
const ROOT_MARGIN: u64 = 8;

/// The unix second from which a pivot with block time `ts` is past what geth peers keep, less
/// [`ROOT_MARGIN`] blocks. XDPoS networks only (a fixed block period); `None` on Ethereum rules,
/// whose pivot follows the beacon finality.
fn root_deadline(spec: &ChainSpec, ts: u64) -> Option<u64> {
    let period = spec.xdpos.period;
    (!spec.ethereum_rules && period > 0)
        .then(|| ts + SNAP_SERVE_DEPTH.saturating_sub(ROOT_MARGIN) * period)
}

/// The answer to a header request while the download holds no history: no headers, same id.
fn empty_headers(id: Option<u64>) -> Eth {
    Eth::BlockHeaders {
        id,
        headers: Vec::new(),
    }
}

/// Bytes of a request or answer that a proof fault writes to the dump file.
const DUMP_MAX: usize = 64 * 1024;

/// `x` in Debug form, cut at `max` bytes. Formatting stops there: an answer of up to 10 MiB is not
/// printed whole on the driver thread.
fn debug_prefix(x: &impl std::fmt::Debug, max: usize) -> String {
    struct Cap(String, usize);
    impl std::fmt::Write for Cap {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            let room = self.1 - self.0.len();
            if s.len() <= room {
                self.0.push_str(s);
                return Ok(());
            }
            let mut end = room;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            self.0.push_str(&s[..end]);
            Err(std::fmt::Error)
        }
    }
    let mut w = Cap(String::new(), max);
    let _ = std::fmt::write(&mut w, format_args!("{x:?}"));
    w.0
}

fn bad(peer: &PeerId, why: impl std::fmt::Display) -> SnapSyncError {
    SnapSyncError::Peer {
        peer: short(peer),
        why: why.to_string(),
    }
}

impl Drv<'_> {
    fn on_event(&mut self, ev: Event) -> Option<(PeerId, Eth)> {
        match ev {
            Event::Connected {
                peer,
                version,
                rank,
                head,
                subs,
                inbound,
            } => {
                let caps: Vec<String> = subs
                    .iter()
                    .map(|s| format!("{}/{}", s.cap().name, s.cap().version))
                    .collect();
                eprintln!(
                    "snap: peer {} connected, eth/{version}, shared {}",
                    short(&peer),
                    if caps.is_empty() {
                        "eth only".to_owned()
                    } else {
                        caps.join(" ")
                    }
                );
                self.known.insert(
                    peer,
                    Peer {
                        version,
                        head,
                        rank,
                        subs,
                        inbound,
                        since: Instant::now(),
                    },
                );
                None
            }
            Event::Disconnected { peer } => {
                self.known.remove(&peer);
                None
            }
            // geth-XDC asks every new peer for its required block (Apothem 83665617) and drops one
            // that does not answer in 15 s. The download holds no history yet: an empty answer means
            // "not reached" and keeps the peer, as geth does.
            Event::Message {
                peer,
                msg: Eth::GetBlockHeaders { id, .. },
            } => {
                let _ = self.peers.send(&peer, empty_headers(id));
                None
            }
            Event::Message { peer, msg } => Some((peer, msg)),
        }
    }

    /// The next message of a peer before `until`; `None` at the deadline.
    fn next(&mut self, until: Instant) -> R<Option<(PeerId, Eth)>> {
        loop {
            if self.stop.is_requested() {
                return Err(SnapSyncError::Stopped);
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            let step = left.min(Duration::from_millis(500));
            let ev = self
                .h
                .block_on(async { timeout(step, self.events.recv()).await });
            match ev {
                Err(_) => {}
                Ok(None) => return Err(SnapSyncError::Io("the net service stopped".into())),
                Ok(Some(ev)) => {
                    if let Some(m) = self.on_event(ev) {
                        return Ok(Some(m));
                    }
                }
            }
        }
    }

    fn has(&self, p: &PeerId, s: Sub) -> bool {
        self.known.get(p).is_some_and(|x| {
            if s.is_xpre() {
                x.subs.iter().any(|y| y.is_xpre())
            } else if s == Sub::Snap {
                // snap/2 serves the same ranges, codes and proofs as snap/1 (EIP-8189)
                x.subs.iter().any(|y| matches!(y, Sub::Snap | Sub::Snap2))
            } else {
                x.subs.contains(&s)
            }
        })
    }

    /// Waits until a peer shares snap/1 (and, for the pin, until `others` more peers are connected
    /// or the wait is over).
    fn wait_peers(&mut self, others: usize) -> R<()> {
        let began = Instant::now();
        let until = began + PEER_WAIT;
        let snap = |d: &Self| d.known.keys().any(|p| d.has(p, Sub::Snap));
        let ready = |d: &Self| snap(d) && d.known.len() > others;
        // the first snap/1 peer and the end of the wait for the pin's peers are two times
        let mut first = snap(self).then(|| began.elapsed());
        // a snap peer that cannot give a pivot (it has no headers, or its pivot failed and it cools)
        // is no peer to stop looking for
        let hunting = self.pivot_src().is_none();
        self.want_snap
            .store(hunting, std::sync::atomic::Ordering::Relaxed);
        let waited = (|| {
            while !ready(self) {
                if self.next(until)?.is_none() {
                    break;
                }
                if first.is_none() && snap(self) {
                    first = Some(began.elapsed());
                }
            }
            R::Ok(())
        })();
        // it stays set between two tries while no peer can give a pivot: discovery and the redial of
        // the boot nodes go on looking for one
        self.want_snap.store(
            self.pivot_src().is_none(),
            std::sync::atomic::Ordering::Relaxed,
        );
        waited?;
        if hunting && self.source().is_some() {
            let first = first.unwrap_or_else(|| began.elapsed()).as_secs();
            let total = began.elapsed().as_secs();
            if total > first {
                eprintln!(
                    "snap: first snap/1 peer after {first} s of this wait; the wait for {} peers (the pin) ended after {total} s with {} connected",
                    others + 1,
                    self.known.len()
                );
            } else {
                eprintln!(
                    "snap: first snap/1 peer after {first} s of this wait, {} peers connected",
                    self.known.len()
                );
            }
        }
        if self.known.is_empty() {
            return Err(SnapSyncError::NoPeers(PEER_WAIT));
        }
        if self.source().is_none() {
            return Err(SnapSyncError::NoSnap(PEER_WAIT));
        }
        Ok(())
    }

    /// The peer that serves state: snap/1, fewest faults.
    fn source(&self) -> Option<PeerId> {
        self.pick(false)
    }

    /// `xone`: only peers that also offer xpre/1 (xOne nodes, which keep older state in their window).
    fn pick(&self, xone: bool) -> Option<PeerId> {
        self.known
            .keys()
            .filter(|p| self.has(p, Sub::Snap) && (!xone || self.has(p, Sub::Xpre)))
            .min_by_key(|p| (self.faults.get(*p).copied().unwrap_or(0), **p))
            .copied()
    }

    /// The snap capability `peer` negotiated: snap/2 when both sides offered it.
    fn snap_sub(&self, peer: &PeerId) -> Sub {
        if self
            .known
            .get(peer)
            .is_some_and(|p| p.subs.contains(&Sub::Snap2))
        {
            Sub::Snap2
        } else {
            Sub::Snap
        }
    }

    /// whether `root` is the pivot root and past [`root_deadline`] while a geth peer (a snap
    /// peer that is not xOne, which keeps only [`SNAP_SERVE_DEPTH`] layers) serves the download.
    /// Logs the first time.
    fn root_expired(&mut self, root: B256) -> bool {
        if self.root_moved == Some(root) {
            return true;
        }
        let Some((r, until)) = self.root_until else {
            return false;
        };
        if r != root || now() < until {
            return false;
        }
        if !self.cands().iter().any(|c| (c.snap1 || c.snap2) && !c.xpre) {
            return false;
        }
        eprintln!(
            "snap: root {root} is past what geth peers keep by the clock ({} s); moving the pivot before they drop it",
            now().saturating_sub(until)
        );
        self.root_until = None;
        self.root_moved = Some(root);
        true
    }

    fn src(&self) -> R<PeerId> {
        self.source().ok_or(SnapSyncError::NoSnap(Duration::ZERO))
    }

    /// The peer whose head a pivot is taken from: a snap peer that is not cooling down,
    /// the best head by Status rank first (see [`pivot_pick`]).
    fn pivot_src(&self) -> Option<PeerId> {
        let now = Instant::now();
        pivot_pick(
            self.known
                .iter()
                .filter(|(id, _)| self.has(id, Sub::Snap))
                .map(|(id, p)| {
                    let cooling = self.cooling.get(id).is_some_and(|t| *t > now);
                    (*id, p.rank, cooling)
                }),
        )
    }

    /// A pivot failed on `p`: it is not asked for a pivot again for [`PIVOT_COOLDOWN`].
    fn cool(&mut self, p: &PeerId) {
        self.fault(p);
        self.cooling.insert(*p, Instant::now() + PIVOT_COOLDOWN);
    }

    /// Takes the events of the net service for `dur`: peers that connect meanwhile become known.
    fn idle(&mut self, dur: Duration) -> R<()> {
        let until = Instant::now() + dur;
        while self.next(until)?.is_some() {}
        Ok(())
    }

    fn fault(&mut self, p: &PeerId) {
        *self.faults.entry(*p).or_default() += 1;
    }

    /// One eth request and the answer of the same kind and id (eth/101) from that peer.
    fn eth(&mut self, peer: PeerId, mk: impl FnOnce(Option<u64>) -> Eth) -> R<Eth> {
        self.next_id += 1;
        // eth/101 and public eth/66+ frame a request id; eth/100 and below do not
        let framed = self.known.get(&peer).is_some_and(|p| {
            xone_net::eth::framing(p.version) == xone_net::eth::Framing::RequestId
        });
        let id = framed.then_some(self.next_id);
        let req = mk(id);
        let want = match &req {
            Eth::GetBlockHeaders { .. } => 0,
            Eth::GetBlockBodies { .. } => 1,
            _ => 2,
        };
        let origin = match &req {
            Eth::GetBlockHeaders { query, .. } => Some(query.origin),
            _ => None,
        };
        self.peers
            .send(&peer, req)
            .map_err(|e| bad(&peer, format!("send: {e}")))?;
        let until = Instant::now() + ETH_TIMEOUT;
        while let Some((from, m)) = self.next(until)? {
            if from != peer {
                continue;
            }
            let hit = match &m {
                // a bare (eth/100) answer has no id: a late answer to an earlier request is told
                // apart by its first header
                Eth::BlockHeaders { id: i, headers } => {
                    want == 0
                        && *i == id
                        && (id.is_some() || headers.first().is_none_or(|h| starts(h, origin)))
                }
                Eth::BlockBodies { id: i, .. } => want == 1 && *i == id,
                Eth::Receipts { id: i, .. } => want == 2 && *i == id,
                _ => false,
            };
            if hit {
                return Ok(m);
            }
        }
        self.fault(&peer);
        Err(bad(&peer, "eth request timed out"))
    }

    /// The hash of block `number` from each of `peers`, asked of all of them at once and
    /// awaited together for [`ETH_TIMEOUT`]. A peer that sends no header is left out; one that
    /// does not answer in time takes a fault, as with [`Self::eth`].
    fn header_of_all(&mut self, peers: &[PeerId], number: u64) -> R<Vec<(PeerId, B256)>> {
        let mut wait: HashMap<PeerId, Option<u64>> = HashMap::new();
        for p in peers {
            self.next_id += 1;
            let framed = self.known.get(p).is_some_and(|x| {
                xone_net::eth::framing(x.version) == xone_net::eth::Framing::RequestId
            });
            let id = framed.then_some(self.next_id);
            let req = Eth::GetBlockHeaders {
                id,
                query: GetHeaders {
                    origin: Origin::Number(number),
                    amount: 1,
                    skip: 0,
                    reverse: false,
                },
            };
            if self.peers.send(p, req).is_ok() {
                wait.insert(*p, id);
            }
        }
        let until = Instant::now() + ETH_TIMEOUT;
        let mut out = Vec::new();
        while !wait.is_empty() {
            let Some((from, m)) = self.next(until)? else {
                break;
            };
            if let Some(Some(h)) = take_header(&mut wait, &from, &m, number) {
                out.push((from, h));
            }
        }
        let late: Vec<PeerId> = wait.into_keys().collect();
        for p in &late {
            self.fault(p);
        }
        Ok(out)
    }

    /// The receipts of `hashes` from `peer`, one list per block, a prefix of `hashes`. A list cut
    /// by the peer's size limit (`last_incomplete`) is dropped, so the block is asked for again
    /// instead of failing its receipts root.
    fn receipts(&mut self, peer: PeerId, hashes: Vec<B256>) -> R<Vec<Raw>> {
        let r = self.eth(peer, |id| Eth::GetReceipts {
            id,
            first_index: 0,
            hashes,
        })?;
        Ok(match r {
            Eth::Receipts {
                per_block,
                last_incomplete,
                ..
            } => whole_receipts(per_block, last_incomplete),
            _ => vec![],
        })
    }

    fn headers_from(&mut self, peer: PeerId, origin: Origin, amount: u64) -> R<Vec<Header>> {
        match self.eth(peer, |id| Eth::GetBlockHeaders {
            id,
            query: GetHeaders {
                origin,
                amount,
                skip: 0,
                reverse: false,
            },
        })? {
            Eth::BlockHeaders { headers, .. } => Ok(headers),
            _ => Err(bad(&peer, "not headers")),
        }
    }

    /// One snap/1 or xpre/1 exchange with `peer`: the answer is the next message of that capability
    /// whose request id is `id`.
    fn sub(
        &mut self,
        peer: PeerId,
        sub: Sub,
        code: u64,
        body: Vec<u8>,
        id: u64,
    ) -> Result<(u64, Bytes), PeerError> {
        self.n.snap_bytes += u64::try_from(body.len()).unwrap_or(0);
        self.peers
            .send(
                &peer,
                Eth::Sub {
                    sub,
                    code,
                    body: body.into(),
                },
            )
            .map_err(|e| {
                eprintln!("snap: send to {} failed: {e}", short(&peer));
                PeerError::Disconnected
            })?;
        let until = Instant::now() + SNAP_TIMEOUT;
        loop {
            let next = self.next(until).map_err(|_| PeerError::Disconnected)?;
            let Some((from, m)) = next else {
                return Err(PeerError::Timeout);
            };
            if !self.known.contains_key(&peer) {
                eprintln!("snap: sub: {} not known", short(&peer));
                return Err(PeerError::Disconnected);
            }
            let Eth::Sub {
                sub: s,
                code: c,
                body,
            } = m
            else {
                continue;
            };
            if from != peer || s != sub || s.is_request(c) {
                continue;
            }
            let got = match sub {
                Sub::Snap | Sub::Snap2 => Snap::decode(c, &body).map(|m| m.id()).ok(),
                Sub::Xpre | Sub::Xpre2 => preimage::Message::decode(c, &body)
                    .map(|m| m.id())
                    .or_else(|_| witness::Message::decode(c, &body).map(|m| m.id()))
                    .ok(),
                Sub::Les => xone_snap::les::Message::decode(c, &body)
                    .map(|m| m.id())
                    .ok(),
            };
            if got == Some(id) {
                self.n.snap_bytes += u64::try_from(body.len()).unwrap_or(0);
                return Ok((c, body));
            }
        }
    }
}

impl Drv<'_> {
    /// The connected peers as the scheduler sees them.
    fn cands(&self) -> Vec<Cand> {
        self.known
            .iter()
            .map(|(id, p)| Cand {
                id: *id,
                snap1: p.subs.contains(&Sub::Snap),
                snap2: p.subs.contains(&Sub::Snap2),
                xpre: p.subs.iter().any(|s| s.is_xpre()),
                faults: self.faults.get(id).copied().unwrap_or(0),
            })
            .collect()
    }

    /// Sends what the scheduler gives to idle peers.
    fn pump(&mut self) {
        let cands = self.cands();
        for (peer, req) in self.sched.assign(Instant::now(), &cands) {
            let c = &mut self.n;
            match req {
                Snap::GetAccountRange(_) => c.account_ranges += 1,
                Snap::GetStorageRanges(_) => c.storage_ranges += 1,
                Snap::GetByteCodes(_) => c.byte_codes += 1,
                Snap::GetTrieNodes(_) => c.trie_nodes += 1,
                _ => {}
            }
            let body = req.encode();
            c.snap_bytes += u64::try_from(body.len()).unwrap_or(0);
            let sent = self.peers.send(
                &peer,
                Eth::Sub {
                    sub: self.snap_sub(&peer),
                    code: req.code(),
                    body: body.into(),
                },
            );
            if let Err(e) = sent {
                eprintln!("snap: send to {} failed: {e}", short(&peer));
                // the session is gone (an `unknown peer` is a disconnect the event has not told yet):
                // not a peer to hand the request to again; a Connected event brings it back
                self.known.remove(&peer);
                self.sched.lost(&peer);
                self.sched.bench(peer, Instant::now());
            }
        }
    }

    /// One snap answer from `from`: handed to the scheduler, which matches it to the request that
    /// peer has in flight. Anything else is not ours.
    fn on_snap(&mut self, from: PeerId, sub: Sub, code: u64, body: &[u8]) {
        if !matches!(sub, Sub::Snap | Sub::Snap2) || sub.is_request(code) {
            return;
        }
        let msg = match Snap::decode(code, body) {
            Ok(m) => m,
            Err(e) => {
                // a peer that answers with what it should not: its request goes elsewhere
                if self.sched.request_of(&from).is_some() {
                    eprintln!(
                        "snap: undecodable reply code {code} from {}: {e}",
                        short(&from)
                    );
                    self.fault(&from);
                    self.sched.lost(&from);
                }
                return;
            }
        };
        let req = self.sched.request_of(&from).cloned();
        let cands = self.cands();
        if self
            .sched
            .reply(from, Instant::now(), msg.clone(), body.len(), &cands)
        {
            self.n.snap_bytes += u64::try_from(body.len()).unwrap_or(0);
            let empty = match &msg {
                Snap::AccountRange(r) => r.accounts.is_empty() && r.proof.is_empty(),
                Snap::StorageRanges(r) => r.slots.is_empty() && r.proof.is_empty(),
                Snap::ByteCodes(r) => r.codes.is_empty(),
                Snap::TrieNodes(r) => r.nodes.is_empty(),
                _ => false,
            };
            let e = self.served.entry(from).or_default();
            e.0 += 1;
            e.1 += u64::from(empty);
            e.2 += u64::try_from(body.len()).unwrap_or(0);
            if let Some(req) = req {
                if self.recent.len() >= 16 {
                    self.recent.pop_front();
                }
                self.recent.push_back((req, msg));
            }
        }
    }

    /// The next finished snap request: an answer, or why there is none. Requests go out to every idle
    /// peer meanwhile; one past its deadline goes to another peer. `None` when nothing is queued or
    /// in flight.
    fn flight_poll(&mut self) -> Option<(u64, Result<Snap, PeerError>)> {
        loop {
            self.pump();
            if let Some(done) = self.sched.pop_done() {
                return Some(done);
            }
            if self.sched.is_idle() {
                return None;
            }
            if !self.sched.has_flying() {
                // queued and nobody to take it: not a wait that ends
                self.sched.fail_queued(PeerError::Disconnected);
                continue;
            }
            let until = self
                .sched
                .next_deadline()
                .unwrap_or_else(|| Instant::now() + Duration::from_millis(500));
            match self.next(until) {
                Err(e) => {
                    eprintln!("snap: poll: next failed: {e}");
                    self.sched.fail_all(PeerError::Disconnected);
                }
                Ok(Some((from, Eth::Sub { sub, code, body }))) => {
                    self.on_snap(from, sub, code, &body);
                }
                Ok(_) => {}
            }
            for p in self.sched.expire(Instant::now()) {
                eprintln!("snap: shard peer {}: timeout", short(&p));
                self.fault(&p);
            }
            for p in self.sched.flying_peers() {
                if !self.known.contains_key(&p) {
                    eprintln!("snap: peer {} left with a request in flight", short(&p));
                    self.sched.lost(&p);
                }
            }
        }
    }
}

/// The snap/1 source of `xone_snap::client`: every request goes through the scheduler, which gives it to
/// an idle peer, and to another one when the first times out, leaves or has no data.
struct Src<'a, 'b>(&'a mut Drv<'b>, bool);

impl PeerSource for Src<'_, '_> {
    fn exchange(&mut self, req: Snap) -> Result<Snap, PeerError> {
        let id = req.id();
        self.submit(req);
        loop {
            match self.poll() {
                Some((i, r)) if i == id => return r,
                Some(_) => {}
                None => return Err(PeerError::Disconnected),
            }
        }
    }

    fn depth(&self) -> usize {
        let d = &*self.0;
        let cands = d.cands();
        let usable = cands
            .iter()
            .filter(|c| (c.snap1 || c.snap2) && (!self.1 || c.xpre))
            .count();
        if !self.1 {
            xone_snap::gauge::peers(usable);
        }
        // twice the peers: each is given its next request the moment it answers
        (2 * d.sched.usable(&cands, d.root).min(usable)).clamp(1, 32)
    }

    fn submit(&mut self, req: Snap) {
        if let Some(r) = req.root() {
            self.0.root = Some(r);
            if !self.1 && self.0.root_expired(r) {
                self.0.sched.refuse(req.id(), PeerError::Unavailable);
                return;
            }
        }
        self.0.sched.submit(req, self.1);
    }

    fn poll(&mut self) -> Option<(u64, Result<Snap, PeerError>)> {
        self.0.flight_poll()
    }

    fn cancel(&mut self) {
        self.0.sched.cancel();
    }

    fn exchange_many(&mut self, reqs: Vec<Snap>) -> Vec<Result<Snap, PeerError>> {
        let ids: Vec<u64> = reqs.iter().map(Snap::id).collect();
        for r in reqs {
            self.submit(r);
        }
        self.0.shard_ids = ids.clone();
        let mut got: HashMap<u64, Result<Snap, PeerError>> = HashMap::new();
        while got.len() < ids.len() {
            match self.poll() {
                Some((i, r)) => {
                    got.insert(i, r);
                }
                None => break,
            }
        }
        ids.iter()
            .map(|i| got.remove(i).unwrap_or(Err(PeerError::Disconnected)))
            .collect()
    }

    /// Strike the peer the failed shard went to, not the current pick.
    fn report_shard(&mut self, shard: usize, fault: &Fault) {
        match self.0.shard_ids.get(shard).copied() {
            Some(id) => self.report_request(id, fault),
            None => self.report(fault),
        }
    }

    fn report_request(&mut self, id: u64, fault: &Fault) {
        let d = &mut *self.0;
        let Some(p) = d.sched.peer_of(id) else {
            return self.report(fault);
        };
        eprintln!("snap: peer {}: {fault}", short(&p));
        if let Fault::Proof(_) = fault {
            if let Some((q, a)) = d.recent.iter().rev().find(|(q, _)| q.id() == id) {
                let (q, a) = (debug_prefix(q, DUMP_MAX), debug_prefix(a, DUMP_MAX));
                let _ = std::fs::write(&d.dump, format!("{fault}\n{q}\n{a}\n"));
                let clip = |x: &str| x.chars().take(1500).collect::<String>();
                eprintln!("snap:   request {}\nsnap:   answer {}", clip(&q), clip(&a));
            }
        }
        d.fault(&p);
    }

    fn report(&mut self, fault: &Fault) {
        if let Some(p) = self.0.pick(self.1) {
            eprintln!("snap: peer {}: {fault}", short(&p));
            self.0.fault(&p);
        }
    }
}

/// The 0x88 state of one gap block, for `gap_snapshot::build`. Slots by hashed key.
struct One {
    account: Account,
    slots: BTreeMap<B256, U256>,
}

impl StateRead for One {
    fn account(&self, a: Address) -> Option<Account> {
        (a == validator_0x88::ADDRESS).then(|| self.account.clone())
    }
    fn storage(&self, a: Address, slot: B256) -> U256 {
        if a != validator_0x88::ADDRESS {
            return U256::ZERO;
        }
        self.slots
            .get(&keccak256(slot))
            .copied()
            .unwrap_or(U256::ZERO)
    }
}

/// The receipt lists of an answer without the last one when the peer says it is cut short.
fn whole_receipts(mut per_block: Vec<Raw>, last_incomplete: bool) -> Vec<Raw> {
    if last_incomplete {
        per_block.pop();
    }
    per_block
}

/// One block's receipts from the eth list: each item is a consensus encoding (a typed receipt
/// inside an RLP string, as a transaction is).
pub(crate) fn receipts_of(raw: &Raw) -> Result<Vec<Bytes>, alloy_rlp::Error> {
    let mut b = &raw.0[..];
    let h = alloy_rlp::Header::decode(&mut b)?;
    if !h.list || b.len() != h.payload_length {
        return Err(alloy_rlp::Error::UnexpectedString);
    }
    let mut out = Vec::new();
    while !b.is_empty() {
        out.push(receipt_of(&Raw::decode(&mut b)?)?);
    }
    Ok(out)
}

/// One receipt of the wire list as its consensus encoding. Two shapes arrive: xOne serves the
/// consensus form (a typed receipt inside an RLP string, a legacy one as the list `[status, cumulative
/// gas, bloom, logs]`), and geth-XDC serves eth/69's, with no bloom: the list `[type, status or
/// post-state, cumulative gas, logs]` (`eth/protocols/eth/receipt.go:31-36`, answered even on the
/// XDPOS2 wire, `handlers.go:337-345`). The bloom is derived from the logs, as the body check does.
fn receipt_of(r: &Raw) -> Result<Bytes, alloy_rlp::Error> {
    let mut b = &r.0[..];
    let h = alloy_rlp::Header::decode(&mut b)?;
    if !h.list {
        return Ok(from_wire(r));
    }
    // the third item is a 256-byte bloom in the consensus form and the gas used in eth/69's
    let mut probe = b;
    let (_, _, third) = (
        alloy_rlp::Header::decode_bytes(&mut probe, false)?,
        alloy_rlp::Header::decode_bytes(&mut probe, false)?,
        alloy_rlp::Header::decode_bytes(&mut probe, false)?,
    );
    if third.len() == 256 {
        return Ok(from_wire(r));
    }
    let tx_type = u8::decode(&mut b)?;
    if tx_type == 6 {
        // EIP-8141: `[6, cumulativeGas, payer, frameReceipts]`.
        let cumulative_gas_used = u64::decode(&mut b)?;
        let payer = alloy_primitives::Address::decode(&mut b)?;
        let frames = Vec::<xone_evm::special::FrameReceipt>::decode(&mut b)?;
        if !b.is_empty() {
            return Err(alloy_rlp::Error::UnexpectedLength);
        }
        let frame = xone_evm::special::FrameTxReceipt { payer, frames };
        return Ok(Bytes::from(
            Receipt {
                tx_type,
                post_state_or_status: Bytes::new(),
                cumulative_gas_used,
                logs: vec![],
                frame: Some(Box::new(frame)),
            }
            .encode_consensus(),
        ));
    }
    let post_state_or_status = Bytes::decode(&mut b)?;
    let cumulative_gas_used = u64::decode(&mut b)?;
    let logs = Vec::<alloy_primitives::Log>::decode(&mut b)?;
    if !b.is_empty() {
        return Err(alloy_rlp::Error::UnexpectedLength);
    }
    Ok(Bytes::from(
        Receipt {
            tx_type,
            post_state_or_status,
            cumulative_gas_used,
            logs,
            frame: None,
        }
        .encode_consensus(),
    ))
}

/// The sign transactions of a block, as the executor records them (`xone_executor`:
/// `signed_hash` of each transaction, the sender, the receipt status).
fn signs_of(chain_id: u64, number: u64, body: &Body, receipts: &[Bytes]) -> R<Vec<SignRow>> {
    let err = |why: String| SnapSyncError::Block { number, why };
    let mut out = Vec::new();
    for (raw, r) in body.transactions.iter().zip(receipts) {
        let t = xone_executor::tx::decode(raw, chain_id).map_err(|e| err(e.to_string()))?;
        if let Some(signed) = signed_hash(t.to, &t.data) {
            let r = Receipt::decode(r).map_err(|e| err(e.to_string()))?;
            out.push(SignRow {
                sender: t.from,
                signed,
                ok: r.post_state_or_status[..] == [1u8],
            });
        }
    }
    Ok(out)
}

/// The datadir holds nothing yet: snap sync applies. A datadir that holds a chain continues it.
pub fn is_fresh(datadir: &Path) -> Result<bool, String> {
    let dir = datadir.join("xone");
    if !dir.join("head.json").exists() && !dir.exists() {
        return Ok(true);
    }
    let s = store::open(&dir, RETENTION, None, false).map_err(|e| e.to_string())?;
    Ok(store::load(&s).map_err(|e| e.to_string())?.is_none())
}

/// XDC mainnet.
const XDC_MAINNET: u64 = 50;

/// the pin rule of snap sync on `chain_id`, checked before any peer is dialled.
/// XDC mainnet refuses to start without a pins file. The other XDC networks keep the header the
/// peers serve, and the answer is the warning to log. Under Ethereum rules the pivot comes from the
/// consensus client (`--snap.beacon`), so no pin applies.
/// `pins` is the number of entries in the `--snap.pins` file, `None` without the flag. A file with
/// no entries (empty, or only comments, blank lines and `chunk` lines) counts as no pins file.
pub(crate) fn pin_policy(
    chain_id: u64,
    ethereum_rules: bool,
    pins: Option<usize>,
) -> R<Option<&'static str>> {
    if ethereum_rules || pins.is_some_and(|n| n > 0) {
        return Ok(None);
    }
    if chain_id == XDC_MAINNET {
        return Err(match pins {
            None => SnapSyncError::PinsRequired,
            Some(_) => SnapSyncError::PinsEmpty,
        });
    }
    Ok(Some(match pins {
        None => "no --snap.pins: the pivot's epoch-switch header is taken from the connected peers; pass --snap.pins for a trust root you choose",
        Some(_) => "the --snap.pins file has no entries: the pivot's epoch-switch header is taken from the connected peers; add a `<number> <0x hash>` line for a trust root you choose",
    }))
}

/// The entries of the `--snap.pins` file, `None` without the flag.
pub(crate) fn read_pins(cfg: &Config) -> R<Option<Vec<(u64, B256)>>> {
    let Some(p) = &cfg.sync.snap_pins else {
        return Ok(None);
    };
    let text = std::fs::read_to_string(p)
        .map_err(|e| SnapSyncError::Pins(format!("{}: {e}", p.display())))?;
    parse_pins(&text)
        .map(Some)
        .map_err(|e| SnapSyncError::Pins(format!("{}: {e}", p.display())))
}

/// The pins for the next pivot. A pins file is good for the epoch in which it was made, and a state
/// download re-pivots into later epochs, so the file is read again at each pivot: the operator (or
/// the installer) can refresh it while the sync runs. The trust root stays the file. A readable
/// file with entries is applied by number: the file's hash wins for a number it lists, and a pin
/// already held is kept when the file no longer lists that block, so a refresh that names only a
/// later epoch, or a half-written file that still parses as a prefix, cannot drop the pin of the
/// epoch still in play. A file that cannot be read, parsed or has no entries keeps the pins already
/// held, so it never empties the trust root or falls back to peer majority. Without `--snap.pins`
/// there is nothing to read again.
fn reread_pins(cfg: &Config, held: &[(u64, B256)]) -> Vec<(u64, B256)> {
    match read_pins(cfg) {
        Ok(Some(now)) if !now.is_empty() => {
            let pins = merge_pins(&now, held);
            if pins != held {
                let kept = held
                    .iter()
                    .filter(|p| !now.iter().any(|(n, _)| *n == p.0))
                    .count();
                if kept > 0 {
                    eprintln!(
                        "snap: the --snap.pins file changed: {} entries now, {} earlier pin(s) kept (was {})",
                        now.len(),
                        kept,
                        held.len()
                    );
                } else {
                    eprintln!(
                        "snap: the --snap.pins file changed: {} entries now (was {})",
                        now.len(),
                        held.len()
                    );
                }
            }
            pins
        }
        Ok(Some(_)) => {
            eprintln!(
                "snap: the --snap.pins file has no entries now: the pins held before are kept"
            );
            held.to_vec()
        }
        Ok(None) => held.to_vec(),
        Err(e) => {
            eprintln!("snap: the --snap.pins file cannot be read again ({e}): the pins held before are kept");
            held.to_vec()
        }
    }
}

/// The stop when no pin covers the pivot: the pins file names an older epoch than the pivot's. The
/// sync does not go on unverified. The operator refreshes the file and starts again; with
/// `--state.disk` the rows proven so far are kept in the datadir and the download resumes from its
/// cursors (the pivot moves to the new root and the heal pass repairs what it changed).
fn stale_pins(pivot: u64, switch: u64, pins: &[(u64, B256)], keeps_rows: bool) -> SnapSyncError {
    let newest = match pins.iter().map(|p| p.0).max() {
        Some(n) => format!("the newest pin is block {n}"),
        None => "the file has no pin".to_owned(),
    };
    let rows = if keeps_rows {
        "The state rows downloaded so far are kept in the datadir, and the download resumes from where it stopped."
    } else {
        "--state.disk is off, so the rows downloaded so far are held in memory and are lost when this stops; start with --state.disk to keep them across a stop."
    };
    SnapSyncError::PinsStale(format!(
        "snap sync stopped: the --snap.pins file does not cover the pivot {pivot} (its epoch-switch block is {switch}; {newest}). \
Refresh the file: add one line `<number> <0x hash>` for the most recent epoch-switch block, read from a node or explorer you trust \
(docs/ops/snapshot.md, \"Trust: the pins file\"), then start again with the same command. {rows}"
    ))
}

/// Pins from a freshly read file, plus any held pin whose block number the file does not list.
fn merge_pins(now: &[(u64, B256)], held: &[(u64, B256)]) -> Vec<(u64, B256)> {
    let mut pins = now.to_vec();
    for &pin in held {
        if !now.iter().any(|(n, _)| *n == pin.0) {
            pins.push(pin);
        }
    }
    pins
}

/// Runs snap sync into the empty datadir of `cfg`, then returns; the caller builds the node, which
/// opens the anchored datadir. `stamp` is the p2p client name.
pub fn run(
    cfg: &Config,
    spec: &ChainSpec,
    genesis: &Genesis,
    stamp: &str,
    stop: &Shutdown,
    view: &super::snapview::Handle,
) -> R<()> {
    let io = |e: String| SnapSyncError::Io(e);
    // on XDC chains the runtime and sessions go on to the follower, with the node's own
    // runtime size and peer settings
    let hand_over = !spec.ethereum_rules;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(if hand_over { 4 } else { 2 })
        .thread_name("xone-snap")
        .enable_all()
        .build()
        .map_err(|e| io(e.to_string()))?;
    let key = load_or_create_key(&cfg.datadir).map_err(io)?;
    let mut pc = xone_net::peers::Config::new(
        stamp,
        cfg.network_id.unwrap_or(spec.chain_id),
        spec.genesis_hash,
    );
    pc.max_peers = cfg.p2p.max_peers as usize;
    pc.max_inbound_per_prefix = cfg.p2p.inbound_per_prefix;
    pc.max_outbound_per_group = cfg.p2p.outbound_per_group;
    pc.restrict = cfg.netrestrict().map_err(io)?;
    (pc.proxy, pc.onlynet) = cfg.p2p_proxy().map_err(io)?;
    pc.required_blocks = cfg
        .required_blocks_of_chain(spec.chain_id)
        .map_err(|e| io(e.to_string()))?;
    pc.shutdown_grace = Duration::from_secs(1);
    let g = genesis
        .to_header(spec)
        .map_err(|e| io(format!("genesis: {e}")))?;
    pc.head = g.hash();
    pc.td = g.difficulty;
    // as the node's own net service: the EIP-2124 fork id and the standard ping of Ethereum peers
    pc.fork_schedule = spec.fork_schedule.clone();
    pc.genesis_time = spec.fork_schedule.genesis_time;
    pc.standard_ping |= spec.ethereum_rules;
    pc.offer_snap2 |= offer_snap2(cfg, spec);
    if hand_over {
        // as `services::build_with` sets them for the follower
        if !pc.subs.contains(&Sub::Les) {
            pc.subs.insert(0, Sub::Les);
        }
        pc.subnet = spec.xdpos.subnet;
        pc.standard_ping |= cfg.p2p.standard_ping;
    }
    let (peers, events) = Peers::new(pc.clone(), key);
    peers.set_head_view(g.number, g.timestamp);
    view.set_peers(&peers);
    let mut net = NetService::new(cfg, rt, peers.clone(), key, &pc).map_err(io)?;
    net.start().map_err(|e| io(e.to_string()))?;
    let h = net.handle().runtime();
    let mut d = Drv {
        h,
        view: view.clone(),
        peers,
        events,
        known: BTreeMap::new(),
        next_id: 0,
        stop,
        faults: HashMap::new(),
        cooling: HashMap::new(),
        n: Counts::default(),
        shard_ids: Vec::new(),
        sched: Sched::default(),
        root: None,
        root_until: None,
        root_moved: None,
        recent: VecDeque::new(),
        served: BTreeMap::new(),
        dump: cfg.datadir.join("snap-fault.txt"),
        want_snap: net.handle().want_snap.clone(),
        gap_pools: HashMap::new(),
        window_kept: HashMap::new(),
        witnessed: HashMap::new(),
    };
    let r = sync(&mut d, cfg, spec, genesis);
    let Drv {
        peers,
        events,
        known,
        ..
    } = d;
    if r.is_ok() && hand_over {
        if let Some(rt) = net.release() {
            let live: Vec<Event> = known
                .into_iter()
                .map(|(peer, p)| Event::Connected {
                    peer,
                    version: p.version,
                    rank: p.rank,
                    head: p.head,
                    inbound: p.inbound,
                    subs: p.subs,
                })
                .collect();
            eprintln!(
                "snap: {} peer sessions stay open for the follower",
                live.len()
            );
            *HANDOVER
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Handover {
                rt,
                peers,
                events,
                live,
            });
            return r;
        }
    }
    net.stop();
    r
}

fn sync(d: &mut Drv<'_>, cfg: &Config, spec: &ChainSpec, genesis: &Genesis) -> R<()> {
    let t0 = Instant::now();
    let pins = read_pins(cfg)?;
    // the rule again on the entries this run uses
    pin_policy(
        spec.chain_id,
        spec.ethereum_rules,
        pins.as_ref().map(Vec::len),
    )?;
    let mut pins = pins.unwrap_or_default();
    eprintln!("snap: --syncmode snap on an empty datadir: state download at a pivot (snap/1)");
    let without_rpc;
    let cfg = if gap_rpc_preflight(cfg, spec) {
        let mut c = cfg.clone();
        c.sync.snap_gap_rpc = None;
        without_rpc = c;
        &without_rpc
    } else {
        cfg
    };
    // no snap peer yet is not the end either: peers take minutes to find, and on a network
    // whose public peers serve eth only there is none until the operator names one
    let others = if pins.is_empty() { 1 } else { 0 };
    let began = Instant::now();
    until_snap_peer(
        d,
        |d| d.wait_peers(others),
        |d, e| {
            eprintln!(
                "snap: {}",
                no_server_hint(spec.chain_id, d.known.len(), began.elapsed(), e)
            );
        },
    )?;

    // ---- the head, the pivot, the window, the gap pools and the pivot state. A pivot that the peers'
    // state window has left (every peer answers "no data": `SyncError::Unavailable`) is replaced by a
    // fresh one and the download goes on over what it holds, as geth's syncer does when its pivot
    // moves (`set_root`; the heal pass of `client::sync` repairs what the new root changed).
    let scfg = client::Config::default();
    let t1 = Instant::now();
    let disk = cfg.state_disk();
    let dir = cfg.datadir.join("xone");
    std::fs::create_dir_all(&dir).map_err(|e| SnapSyncError::Io(e.to_string()))?;
    // under --snap.beacon a re-pivot waits for the consensus client to finalize a newer
    // block; asking again at once gave the same root 64 times in 0 s and ended the sync
    let mut last_root = None;
    let tries = if spec.ethereum_rules {
        SAME_ROOT_TRIES
    } else {
        1
    };
    // the first pivot of this run, the current one and its hash: the window snap/2 catches up over
    let span = std::cell::Cell::new((None::<u64>, 0u64, B256::ZERO));
    let mut pivot_fn = |d: &mut Drv<'_>| -> R<(Pivoted, B256)> {
        let (p, root) = fresh_root(d, &mut last_root, tries, SAME_ROOT_WAIT, |d| {
            // the pins of this pivot: the file as it is now, not as it was at the start
            pins = reread_pins(cfg, &pins);
            let p = pivot_window(d, cfg, spec, &pins)?;
            let root = p.anchor.state_root;
            Ok((p, root))
        })?;
        // a root the clock moved away from that comes back (the chain did not advance) is kept
        // until the peers drop it
        d.root_until = match p.win.last() {
            Some(h) if d.root_moved != Some(root) => {
                root_deadline(spec, h.timestamp).map(|u| (root, u))
            }
            _ => None,
        };
        if d.root_moved == Some(root) {
            eprintln!(
                "snap: the chain did not move past root {root}: it is kept until the peers drop it"
            );
            d.root_moved = None;
        }
        let (first, ..) = span.get();
        span.set((
            first.or(Some(p.anchor.number)),
            p.anchor.number,
            p.anchor.hash,
        ));
        eprintln!(
            "snap: state download at root {root} from peer {}",
            short(&d.src()?)
        );
        Ok((p, root))
    };
    // With `--state.disk` the rows are proven straight into the state tables of the store
    // (`SnapState`), with their cursors, so that the download holds no state in memory and a crash
    // resumes it; the install then writes the rest. Otherwise the state is held in memory.
    let (pivoted, rows, rows_in_tables, wide, codes, mut store, got) = if disk {
        // no fsync per commit while the state downloads: a crash of the process loses
        // nothing, a crash of the system rolls back to a steady commit whose rows and cursors agree;
        // the install below makes it steady and durable first
        let mut store = store::open(&dir, RETENTION, Some(SNAP_UNSYNCED), true)
            .map_err(|e| SnapSyncError::Io(e.to_string()))?;
        let (pivoted, st) = match repivot_with(
            d,
            &mut pivot_fn,
            |root| {
                store
                    .snap_state(root)
                    .map_err(|e| SnapSyncError::Io(e.to_string()))
            },
            |st, d| sync_snap2(st, d, cfg, spec, span.get(), &scfg),
        ) {
            Ok(r) => r,
            Err(e @ SnapSyncError::PinsStale(_)) => {
                // a stop the operator resolves: the rows and cursors are on the device before it ends
                if let Err(f) = store.set_durable() {
                    eprintln!("snap: the downloaded rows could not be flushed at the stop: {f}");
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        let want = pivoted.anchor.state_root;
        let io = |e: xone_snap::client::StoreError| SnapSyncError::Io(e.to_string());
        let got = st.root().map_err(io)?;
        if got != want || st.progress().verified != Some(want) {
            return Err(SnapSyncError::Root { got, want });
        }
        eprintln!(
            "snap: state downloaded in {} s: {}; requests: {} account ranges, {} storage ranges, {} bytecodes, {} trie nodes (heal), {} timed out, {} given to another peer, {} answered with no data; every range proven; state root {got} and the trie rows built in one pass",
            t1.elapsed().as_secs(),
            st.summary(),
            d.n.account_ranges,
            d.n.storage_ranges,
            d.n.byte_codes,
            d.n.trie_nodes,
            d.sched.stats.timeouts,
            d.sched.stats.reassigned,
            d.sched.stats.no_data,
        );
        let wide = st.wide_accounts().map_err(io)?;
        // the codes and their analysis are in the store's tables already (`put_codes` of the
        // download): none is read back into memory or written again at the install
        let codes = BTreeMap::new();
        (pivoted, StateRows::default(), true, wide, codes, store, got)
    } else {
        let (pivoted, mut st) = repivot(d, &mut pivot_fn, |st, d| {
            sync_snap2(st, d, cfg, spec, span.get(), &scfg)
        })?;
        let slots: usize = st.storage.values().map(BTreeMap::len).sum();
        let c = &d.n;
        eprintln!(
            "snap: state downloaded in {} s: {} accounts, {slots} slots, {} codes; requests: {} account ranges, {} storage ranges, {} bytecodes, {} trie nodes (heal); every range proven",
            t1.elapsed().as_secs(),
            st.accounts.len(),
            st.codes.len(),
            c.account_ranges,
            c.storage_ranges,
            c.byte_codes,
            c.trie_nodes,
        );
        // ---- the rows, by hashed key as snap/1 gives them. The state root is checked from the hashed
        // rows by the streaming builder (`hashed_root`, no copy of the state), then the rows are moved
        // out of the store, not copied: a network's state is held once.
        let got = xone_snap::server::hashed_root(&st.accounts, &st.storage);
        if got != pivoted.anchor.state_root
            || st.progress.verified != Some(pivoted.anchor.state_root)
        {
            return Err(SnapSyncError::Root {
                got,
                want: pivoted.anchor.state_root,
            });
        }
        let rows = rows_of(&mut st);
        let wide: Vec<B256> = rows
            .accounts
            .iter()
            .filter(|(_, x)| x.balance.is_wide())
            .map(|(h, _)| *h)
            .collect();
        let store = store::open(&dir, RETENTION, None, false)
            .map_err(|e| SnapSyncError::Io(e.to_string()))?;
        let codes = st.codes.clone();
        (pivoted, rows, false, wide, codes, store, got)
    };
    let Pivoted {
        anchor,
        td,
        pin_source,
        win,
        catchup,
        records,
        mut side,
        now,
    } = pivoted;
    let pivot = anchor.number;
    let pv = &anchor.provenance;
    let c = &d.n;
    eprintln!(
        "snap: heal: {} trie-node requests; state root {} verified at the pivot {pivot}",
        c.trie_nodes, anchor.state_root
    );
    // An account above 2^256 is tracked by address by the executor. snap/1 gives only its hash, so
    // its preimage (a handful of accounts at most) is asked of an xOne peer over xpre/1, checked by
    // its hash, or found among the genesis accounts; no other account needs one.
    let mut wide_pre = Vec::new();
    for h in wide {
        // a genesis account (the funded accounts of the XDC networks are the ones above 2^256), a
        // known account of the network, an xOne peer or the gap RPC, each checked by its hash; the
        // local lists go first, as an xOne peer that does not answer costs 3 x 120 s (Apothem)
        let p = None::<Bytes>
            .or_else(|| {
                genesis
                    .alloc
                    .keys()
                    .find(|a| keccak256(a) == h)
                    .map(|a| Bytes::copy_from_slice(a.as_slice()))
            })
            .or_else(|| {
                // a known account of the built-in network (checked by its hash)
                xone_chainspec::Network::ALL
                    .into_iter()
                    .filter(|n| n.try_spec().is_ok_and(|s| s.chain_id == spec.chain_id))
                    .flat_map(|n| n.known_wide_accounts())
                    .find(|a| keccak256(a) == h)
                    .map(|a| Bytes::copy_from_slice(a.as_slice()))
            })
            .or_else(|| wide_preimage(d, h))
            .or_else(|| {
                // the archive RPC of --snap.gap-rpc knows it (checked by its hash)
                let url = cfg.sync.snap_gap_rpc.as_ref()?;
                let mut rpc = gaprpc::Rpc::new(url, pivot).ok()?;
                rpc.preimage(h)
                    .ok()
                    .map(|a| Bytes::copy_from_slice(a.as_slice()))
            })
            .ok_or(SnapSyncError::WideAddress(h))?;
        wide_pre.push((h, p));
    }
    eprintln!(
        "snap: state root {got} rebuilt from {} hashed accounts and {} hashed slots; no preimages needed",
        if rows_in_tables { "the".to_string() } else { rows.accounts.len().to_string() },
        if rows_in_tables { "stored".to_string() } else { rows.storage.len().to_string() }
    );

    // ---- install
    side.codes = codes;
    let parent_header = match win.last() {
        Some(h) => h.clone(),
        None => {
            return Err(SnapSyncError::Block {
                number: pivot,
                why: "pivot header missing from the window".into(),
            })
        }
    };
    let install = Install {
        anchor: Bytes::from(anchor.encode()),
        headers: win,
        records,
        state: rows,
        preimages: wide_pre,
        retention: RETENTION,
        rows_in_tables,
    };
    let t_sync = Instant::now();
    store
        .set_durable()
        .map_err(|e| SnapSyncError::Io(e.to_string()))?;
    eprintln!(
        "snap: the download's writes are on the device ({} ms)",
        t_sync.elapsed().as_millis()
    );
    crate::snapshot::install(&dir, &mut store, pivot, anchor.hash, td, &side, install)
        .map_err(|e| SnapSyncError::Io(e.to_string()))?;
    let record = format!(
        "pivot {pivot} {}\nstate_root {}\nswitch {} {}\npin {pin_source}\nsynced_at {now}\n",
        anchor.hash, anchor.state_root, pv.switch_number, pv.switch_hash
    );
    std::fs::write(dir.join("snap-pivot.txt"), record)
        .map_err(|e| SnapSyncError::Io(e.to_string()))?;
    eprintln!(
        "snap: installed pivot {pivot} as an anchored datadir in {} s total ({} MB over snap/1); executing from {}",
        t0.elapsed().as_secs(),
        d.n.snap_bytes / 1_000_000,
        pivot + 1
    );
    for (p, (n, empty, bytes)) in &d.served {
        eprintln!(
            "snap: served by peer {}: {n} answers ({empty} empty), {} MB",
            short(p),
            bytes / 1_000_000
        );
    }
    match apply_bal_catchup(d, cfg, spec, &mut store, &parent_header, &catchup) {
        Ok(0) => {}
        Ok(n) => eprintln!(
            "snap: BAL catch-up advanced the state by {n} block(s) to {}; ordinary execution continues from there",
            parent_header.number + n
        ),
        Err(e) => eprintln!("snap: BAL catch-up stopped ({e}); ordinary execution continues from the head"),
    }
    Ok(())
}

/// The rows of a downloaded state, taken out of `st` (the storage roots are rebuilt from the slots
/// at the install). Shared with the Ethereum snap testkit case.
pub(crate) fn rows_of(st: &mut StateStore) -> StateRows {
    let mut rows = StateRows {
        accounts: std::mem::take(&mut st.accounts)
            .into_iter()
            .map(|(h, a)| {
                (
                    h,
                    Account {
                        nonce: a.nonce,
                        balance: a.balance,
                        code_hash: a.code_hash,
                        ..Default::default()
                    },
                )
            })
            .collect(),
        ..Default::default()
    };
    let storage = std::mem::take(&mut st.storage);
    rows.storage
        .reserve_exact(storage.values().map(BTreeMap::len).sum());
    for (h, slots) in storage {
        rows.storage
            .extend(slots.into_iter().map(|(k, v)| (h, k, v)));
    }
    rows
}

/// Asks of a pivot whose root is not `last` (the root given before) at most `tries` times,
/// `wait` apart, and returns the last answer either way; `last` becomes its root.
fn fresh_root<C, T>(
    c: &mut C,
    last: &mut Option<B256>,
    tries: u32,
    wait: Duration,
    mut pivot: impl FnMut(&mut C) -> R<(T, B256)>,
) -> R<(T, B256)> {
    let mut i = 0;
    loop {
        i += 1;
        let (p, root) = pivot(c)?;
        if Some(root) != *last || i >= tries {
            *last = Some(root);
            return Ok((p, root));
        }
        if i == 1 {
            eprintln!(
                "snap: the pivot source still names root {root}; waiting for a newer finalized block (up to {} s)",
                wait.as_secs() * u64::from(tries)
            );
        }
        std::thread::sleep(wait);
    }
}

/// Re-pivots that wait for a newer pivot root under --snap.beacon, [`SAME_ROOT_WAIT`] apart
/// (30 min: the finality of an Ethereum network moves every 6.4 min).
const SAME_ROOT_TRIES: u32 = 150;
#[cfg(not(test))]
const SAME_ROOT_WAIT: Duration = Duration::from_secs(12);
#[cfg(test)]
const SAME_ROOT_WAIT: Duration = Duration::ZERO;

/// Most re-pivots in a row that kept nothing new (the counts of the store did not change): each is a
/// fresh pivot for a download the peers' state window outran. A move after progress starts the count
/// again, so a state that takes hours (Hoodi: a pivot lasts ~11 min) is not cut off.
const MAX_REPIVOTS: u32 = 64;
/// Most peer failures in a row (a disconnect or a timeout of the source) without progress before
/// the download gives up. Each one takes a fresh pivot, so the next request goes to the peer with
/// the fewest faults; the rows already proven stay (on Hoodi the two snap peers dropped
/// the session once each, and the whole sync stopped at the first drop).
const MAX_PEER_FAILURES: u32 = 8;

/// Downloads the state of a pivot with `run`; on `SyncError::Unavailable` asks `pivot` for a fresh one
/// and runs again over the same store (`StateStore::set_root`), up to [`MAX_REPIVOTS`] times in a row
/// without progress.
fn repivot<C, T>(
    c: &mut C,
    pivot: impl FnMut(&mut C) -> R<(T, B256)>,
    run: impl FnMut(&mut StateStore, &mut C) -> Result<(), SyncError>,
) -> R<(T, StateStore)> {
    repivot_with(c, pivot, |root| Ok(StateStore::new(root)), run)
}

/// [`repivot`] over any [`Backend`]: `mk` opens it at the first pivot's root (a store on disk resumes
/// the cursors of an earlier run there). The progress gauge starts at that store
/// (`xone_snap::gauge::fresh`); a move to a new pivot over the same store keeps its counts.
fn repivot_with<C, T, B: Backend>(
    c: &mut C,
    mut pivot: impl FnMut(&mut C) -> R<(T, B256)>,
    mk: impl FnOnce(B256) -> R<B>,
    mut run: impl FnMut(&mut B, &mut C) -> Result<(), SyncError>,
) -> R<(T, B)> {
    let mut t = Instant::now();
    let (mut p, root) = pivot(c)?;
    let mut setup = t.elapsed().as_secs_f64();
    let mut st = mk(root)?;
    // a fresh download: `eth_syncing` counts from here; a move below keeps the store and its counts
    xone_snap::gauge::fresh();
    let (mut moves, mut idle, mut kept) = (0, 0, st.summary());
    let (mut peer_fails, mut peer_kept) = (0u32, st.summary());
    loop {
        t = Instant::now();
        match run(&mut st, c) {
            Ok(()) => return Ok((p, st)),
            Err(SyncError::Unavailable) => {
                let now = st.summary();
                idle = if now == kept { idle + 1 } else { 0 };
                kept = now;
                if idle >= MAX_REPIVOTS {
                    return Err(SyncError::Unavailable.into());
                }
                moves += 1;
                xone_snap::gauge::moved();
                let down = t.elapsed().as_secs_f64();
                t = Instant::now();
                let (np, root) = xone_snap::gauge::uncounted(|| pivot(c))?;
                let next = t.elapsed().as_secs_f64();
                eprintln!(
                    "snap: no peer serves root {}: pivot moved to root {root} (move {moves}); kept {}; last pivot: {setup:.1} s to set up, {down:.1} s of download; next: {next:.1} s to set up",
                    st.progress().root,
                    st.summary(),
                );
                setup = next;
                p = np;
                st.set_root(root)
                    .map_err(|e| SnapSyncError::Io(e.to_string()))?;
            }
            Err(SyncError::Peer(e)) => {
                let now = st.summary();
                peer_fails = if now == peer_kept { peer_fails + 1 } else { 1 };
                peer_kept = now;
                if peer_fails > MAX_PEER_FAILURES {
                    return Err(SyncError::Peer(e).into());
                }
                eprintln!(
                    "snap: source peer failed ({e}); fresh pivot and source (failure {peer_fails} of {MAX_PEER_FAILURES} in a row); kept {}",
                    st.summary()
                );
                let (np, root) = xone_snap::gauge::uncounted(|| pivot(c))?;
                p = np;
                st.set_root(root)
                    .map_err(|e| SnapSyncError::Io(e.to_string()))?;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// [`client::sync_with`] over either store (memory or `--state.disk` tables). snap/2: a
/// finished download whose pivot moved from `first` to `cur` (hash `tip`) is caught up with the
/// access lists of the blocks in `(first, cur]` instead of healing; the root is checked, and a
/// missing or wrong list falls back to the snap/1 heal over the same rows.
// ponytail: `first` is the first pivot of this process; rows a --state.disk store kept from an
// earlier process at an older pivot miss the root check and heal. Persist the oldest pivot if that
// case matters.
fn sync_snap2<B: Backend>(
    st: &mut B,
    d: &mut Drv<'_>,
    cfg: &Config,
    spec: &ChainSpec,
    (first, cur, tip): (Option<u64>, u64, B256),
    scfg: &client::Config,
) -> Result<(), SyncError> {
    let plan = match first {
        Some(first) if first < cur && client::access_ready(st.progress()) => {
            access_plan(d, cfg, spec, (first, cur, tip))
        }
        _ => None,
    };
    if let Some(p) = &plan {
        eprintln!(
            "snap: snap/2 catch-up over {} blocks instead of healing",
            p.blocks.len()
        );
    }
    client::sync_with(st, &mut Src(d, false), scfg, plan.as_ref())
}

/// Blocks a snap/2 catch-up covers at most; a longer window heals.
const MAX_ACCESS_WINDOW: u64 = 1024;

/// Whether the snap hello offers snap/2: `--snap.v2 on`; `auto` once Amsterdam is active by the
/// clock on an Ethereum chain; never `off`. A peer that negotiates snap/2 cannot serve trie nodes,
/// so offering it is what makes the lists the only way to catch up with that peer.
fn offer_snap2(cfg: &Config, spec: &ChainSpec) -> bool {
    match cfg.sync.snap_v2.as_str() {
        "off" => false,
        "on" => true,
        _ => spec.ethereum_rules && spec.is_amsterdam_at(u64::MAX, super::core::now()),
    }
}

/// The (block hash, access-list hash) of every block in `(first, cur]` from the source, linked to
/// each other and ending at `tip`. `None` when snap/2 is off, no peer speaks it, the window is
/// too long, or a header does not fit: the run heals instead. Nothing here is trusted: the lists
/// are checked against these hashes and the result against the pivot's state root.
fn access_plan(
    d: &mut Drv<'_>,
    cfg: &Config,
    spec: &ChainSpec,
    (first, cur, tip): (u64, u64, B256),
) -> Option<client::AccessPlan> {
    // XDC chains never catch up from access lists: their headers carry no list hash
    if !spec.ethereum_rules || cfg.sync.snap_v2 == "off" || cur - first > MAX_ACCESS_WINDOW {
        return None;
    }
    if !d.known.values().any(|p| p.subs.contains(&Sub::Snap2)) {
        return None;
    }
    let src = d.src().ok()?;
    let mut headers: Vec<Header> = Vec::new();
    let mut next = first + 1;
    while next <= cur {
        let got = d
            .headers_from(src, Origin::Number(next), HEADERS.min(cur - next + 1))
            .ok()?;
        if got.is_empty() {
            return None;
        }
        for h in got {
            if next > cur {
                break;
            }
            if h.number != next || headers.last().is_some_and(|p| h.parent_hash != p.hash()) {
                return None;
            }
            headers.push(h);
            next += 1;
        }
    }
    let last = headers.last()?;
    if last.hash() != tip {
        return None;
    }
    if cfg.sync.snap_v2 == "auto" && !spec.is_amsterdam_at(last.number, last.timestamp) {
        return None;
    }
    let blocks = headers
        .iter()
        .map(|h| h.block_access_list_hash.map(|b| (h.hash(), b)))
        .collect::<Option<Vec<_>>>()?;
    Some(client::AccessPlan { blocks })
}

/// Headers [`advance`] may walk past a Status head that is `age` old: one block a second (faster
/// than any XDC period) plus a few batches. A peer that serves more feeds an endless run.
fn advance_cap(age: Duration) -> u64 {
    age.as_secs().saturating_add(4 * HEADERS)
}

/// Follows the chain from `head` to the tip of `src`: the headers after it, each linked to its
/// parent, at most `cap` of them. `fetch(n)` asks `src` for the headers from `n`.
fn advance(
    src: PeerId,
    mut head: Header,
    cap: u64,
    mut fetch: impl FnMut(u64) -> R<Vec<Header>>,
) -> R<(Header, B256)> {
    let start = head.number;
    loop {
        let more = fetch(head.number + 1)?;
        for x in &more {
            if x.number != head.number + 1 || x.parent_hash != head.hash() {
                return Err(bad(&src, format!("header {} does not link", x.number)));
            }
            head = x.clone();
        }
        if head.number - start > cap {
            return Err(bad(
                &src,
                format!("more than {cap} headers after its Status head"),
            ));
        }
        if more.len() < HEADERS as usize {
            let h = head.hash();
            return Ok((head, h));
        }
    }
}

/// The total difficulty at `pivot`, from a peer's Status (`td` at block `at`) and the linked headers
/// between the two: `td(n) = td(n - 1) + difficulty(n)`, which is what geth-XDC puts in its Status
/// (`xdcHandshakeTD`, `eth/protocols/eth/handshake.go:87-104`: the stored TD of the head). `None`
/// when a header between them is not held, or the Status td saturated (`Peers` ranks with a u64).
fn td_at(headers: &BTreeMap<u64, Header>, (at, td): (u64, u64), pivot: u64) -> Option<U256> {
    if td == u64::MAX {
        return None;
    }
    let mut t = U256::from(td);
    for n in pivot.min(at) + 1..=pivot.max(at) {
        let d = headers.get(&n)?.difficulty;
        t = if pivot < at { t.checked_sub(d)? } else { t + d };
    }
    Some(t)
}

/// The total difficulty at `pivot` from the Statuses of every peer (the source among them) whose
/// head is in the linked run: the value the most peers agree on, at least two, a tie going to the
/// lower value; else 0, the unknown value an anchored start already handles (the window's own sum
/// is a lower bound). One peer's Status never sets it, and peers that agree on a higher value must
/// outnumber those on the true one. TD is only advertised and ranked; it does not enter XDPoS
/// fork choice.
fn pivot_td(
    headers: &BTreeMap<u64, Header>,
    statuses: impl IntoIterator<Item = (B256, u64)>,
    pivot: u64,
) -> U256 {
    let at: HashMap<B256, u64> = headers.values().map(|h| (h.hash(), h.number)).collect();
    let mut seen: BTreeMap<U256, usize> = BTreeMap::new();
    for (hash, rank) in statuses {
        if let Some(t) = at
            .get(&hash)
            .and_then(|n| td_at(headers, (*n, rank), pivot))
        {
            *seen.entry(t).or_default() += 1;
        }
    }
    seen.into_iter()
        .filter(|(_, c)| *c >= 2)
        .max_by_key(|(t, c)| (*c, std::cmp::Reverse(*t)))
        .map_or(U256::ZERO, |(t, _)| t)
}

/// What one pivot needs before its state is downloaded: the verified anchor and the window and gap
/// pools below it.
struct Pivoted {
    anchor: Anchor,
    /// The total difficulty at the pivot; 0 (unknown) unless two or more peers' Statuses agree.
    td: U256,
    pin_source: String,
    win: Vec<Header>,
    /// Headers `pivot+1..=head`, already linked, for the optional BAL catch-up.
    catchup: Vec<Header>,
    records: Vec<Record>,
    side: Side,
    now: u64,
}

/// The head of the source peer, the pivot `head - 64` (lowered to the first block whose anchor
/// verifies), its window of headers, bodies and receipts, and the candidate pool of each gap block.
fn pivot_window(
    d: &mut Drv<'_>,
    cfg: &Config,
    spec: &ChainSpec,
    pins: &[(u64, B256)],
) -> R<Pivoted> {
    // a peer that answered "no data" at the last pivot may serve the next one
    d.faults.clear();
    // a peer that is at genesis, on an old chain or does not answer is a fault of that peer: the
    // next pivot asks another, and the sync waits for a usable one instead of ending
    // a pivot that fails only because no snap/1 peer is left waits for one, as the first wait
    // does; any other fault ends after PIVOT_WAIT
    let began = Instant::now();
    let r = until_snap_peer(
        d,
        |d| {
            retry_on_peer_fault(
                d,
                PIVOT_WAIT,
                |d| pivot_once(d, cfg, spec, pins),
                |d, e| {
                    // the peer that failed cools down, not the pivot source when another peer failed
                    // (a peer without the window's bodies cooled the only snap/1 peer for 300 s)
                    if let Some(p) = blamed(d.known.keys(), e).or_else(|| d.pivot_src()) {
                        d.cool(&p);
                    }
                },
                |d| {
                    // while no peer can give a pivot, discovery and the redial of boot nodes look for one
                    //
                    let none = d.pivot_src().is_none();
                    d.want_snap
                        .store(none, std::sync::atomic::Ordering::Relaxed);
                    d.idle(PIVOT_RETRY)
                },
            )
        },
        |d, e| {
            eprintln!(
                "snap: {}",
                no_server_hint(spec.chain_id, d.known.len(), began.elapsed(), e)
            )
        },
    );
    d.want_snap
        .store(false, std::sync::atomic::Ordering::Relaxed);
    r
}

/// The connected peer a fault names (`SnapSyncError::Peer` carries its short id).
fn blamed<'a>(known: impl Iterator<Item = &'a PeerId>, e: &SnapSyncError) -> Option<PeerId> {
    let SnapSyncError::Peer { peer, .. } = e else {
        return None;
    };
    known.copied().find(|p| short(p) == *peer)
}

/// Peers within this share (1/100) of the best Status rank are candidates for the pivot.
const NEAR_BEST_DIV: u64 = 100;

/// How long a peer whose pivot failed is left alone: the next try goes to another peer at once.
const PIVOT_COOLDOWN: Duration = Duration::from_secs(300);

/// The pivot source of `(peer, Status rank, cooling down)`. A cooling peer is never picked (when
/// every peer is cooling there is none, and the caller waits). Of the others, a peer within
/// 1/[`NEAR_BEST_DIV`] of the best rank comes first, the highest rank first among them. Rank is the
/// total difficulty of the Status head, which grows with the chain: a peer at genesis, or one on a
/// chain that stopped at an old V1 height, ranks far below a peer at the tip and is asked only when
/// no better peer is left.
fn pivot_pick(peers: impl Iterator<Item = (PeerId, u64, bool)>) -> Option<PeerId> {
    let peers: Vec<_> = peers.filter(|p| !p.2).collect();
    let best = peers.iter().map(|p| p.1).max()?;
    let floor = best - best / NEAR_BEST_DIV;
    peers
        .into_iter()
        .min_by_key(|p| (p.1 < floor, std::cmp::Reverse(p.1), p.0))
        .map(|p| p.0)
}

/// A pivot that failed because of the peer it asked (no snap peer left, a head at genesis or at a V1
/// height, an empty or bad answer) and may work with another peer or later.
fn is_peer_fault(e: &SnapSyncError) -> bool {
    matches!(
        e,
        SnapSyncError::Peer { .. }
            | SnapSyncError::NoPivot { .. }
            | SnapSyncError::V1(_)
            | SnapSyncError::NoSnap(_)
            | SnapSyncError::NoPeers(_)
            | SnapSyncError::RequiredMissing { .. }
    )
}

/// How long a pivot is retried on peer faults before the sync gives up.
#[cfg(not(test))]
const PIVOT_WAIT: Duration = Duration::from_secs(15 * 60);
#[cfg(test)]
const PIVOT_WAIT: Duration = Duration::from_millis(200);
/// Pause between two tries of a pivot, taking peer events.
const PIVOT_RETRY: Duration = Duration::from_secs(5);
/// A waiting sync says so this often.
const PIVOT_LOG: Duration = Duration::from_secs(30);

/// Runs `once` until it succeeds or fails with something other than a peer fault. After a peer
/// fault `fault` charges the peer (it is given the fault) and `pause` waits, then the pivot is tried again (with another
/// peer, or a better one that connected meanwhile); `wait` after the first fault ends the retries
/// and the last fault is returned.
fn retry_on_peer_fault<C, T>(
    c: &mut C,
    wait: Duration,
    once: impl FnMut(&mut C) -> R<T>,
    fault: impl FnMut(&mut C, &SnapSyncError),
    pause: impl FnMut(&mut C) -> R<()>,
) -> R<T> {
    retry_on_peer_fault_saying(c, wait, once, fault, pause, |l| eprintln!("snap: {l}"))
}

/// [`retry_on_peer_fault`], with the waiting line given to `say`.
fn retry_on_peer_fault_saying<C, T>(
    c: &mut C,
    wait: Duration,
    mut once: impl FnMut(&mut C) -> R<T>,
    mut fault: impl FnMut(&mut C, &SnapSyncError),
    mut pause: impl FnMut(&mut C) -> R<()>,
    mut say: impl FnMut(&str),
) -> R<T> {
    let mut until: Option<Instant> = None;
    let mut told: Option<Instant> = None;
    let mut last = String::new();
    loop {
        let e = match once(c) {
            Err(e) if is_peer_fault(&e) => e,
            r => return r,
        };
        fault(c, &e);
        let until = *until.get_or_insert_with(|| Instant::now() + wait);
        let now = Instant::now();
        if now >= until {
            return Err(e);
        }
        // a new fault is said at once (each peer's own reason); the same one every PIVOT_LOG
        let said = e.to_string();
        if said != last || told.is_none_or(|t| now.duration_since(t) >= PIVOT_LOG) {
            told = Some(now);
            last = said;
            say(&no_pivot_hint(&e, until - now));
        }
        pause(c)?;
    }
}

/// a wait for a snap/1 peer has no end. Public discovery on XDC mainnet rarely finds a
/// snap/1 server: nearly every public peer shares eth only, no public bootnode was usable, and a
/// crawl from the built-in bootnodes got no answer to an ENR request (EIP-868), so no node can be
/// picked for `snap` before it is dialled. A cold start can take far longer than [`PIVOT_WAIT`]. Until one connects, the sync waits and says how to
/// add one, as geth's syncer waits; it does not end after [`PIVOT_WAIT`] (a node under a service
/// manager then restarted into the same wait, with a fresh peer table). Only a missing snap/1 peer
/// ([`SnapSyncError::NoSnap`], [`SnapSyncError::NoPeers`]) is waited out; `hint` is called after
/// each failed wait. Any other result is returned.
fn until_snap_peer<C, T>(
    c: &mut C,
    mut once: impl FnMut(&mut C) -> R<T>,
    mut hint: impl FnMut(&mut C, &SnapSyncError),
) -> R<T> {
    loop {
        match once(c) {
            Err(e @ (SnapSyncError::NoSnap(_) | SnapSyncError::NoPeers(_))) => hint(c, &e),
            r => return r,
        }
    }
}

/// The network a [`no_server_hint`] names: the chain the node runs, not always XDC mainnet.
fn hint_network(chain_id: u64) -> &'static str {
    match chain_id {
        50 => "XDC mainnet",
        51 => "Apothem",
        _ => "this network",
    }
}

/// The line a sync without a snap/1 peer logs after each [`PEER_WAIT`]. It names the
/// node's own network, says that the HTTP RPC answers only sync status until the state
/// download ends, and lists what an operator can do: test the snap server it named (a firewall or
/// a resolver that rewrites the seed name leaves it unreachable while eth peers connect), name
/// another, or start over in full mode.
fn no_server_hint(chain_id: u64, connected: usize, waited: Duration, e: &SnapSyncError) -> String {
    let now = match e {
        SnapSyncError::NoPeers(_) => "no peer connected".to_owned(),
        _ => format!("{connected} peer(s) connected, none serves snap/1 with a usable head"),
    };
    format!(
        "no snap/1 server after {} s ({now}); still waiting. Until the state download ends the HTTP \
         RPC answers only {} (state methods return an error) and WS stays closed. Public discovery \
         on {} rarely finds a snap server (most public peers serve eth only). {SNAP_FIXES}",
        waited.as_secs(),
        super::snaprpc::served_list(),
        hint_network(chain_id)
    )
}

/// What an operator can do when no peer gives a usable snap/1 pivot: the same list whether no peer
/// is connected ([`no_server_hint`]) or peers are connected and none serves a pivot that works
/// ([`no_pivot_hint`]).
const SNAP_FIXES: &str = "To fix: (1) test the snap server you named with `xone p2p check \
     <enode>`; if it is unreachable while eth peers connect, outbound TCP to its port is blocked or \
     the seed name resolves to a wrong address; (2) name a reachable snap server with --bootnodes, \
     static-nodes.json or a peers.json from a node that synced; or (3) stop and start with \
     --syncmode full on a new datadir, which needs no snap server but executes from genesis";

/// The line a pivot wait logs while peers are connected but none gives a usable pivot (a snap/1
/// peer whose pivot failed, peers at genesis or on an old chain): the fault, the time left, and
/// the fixes of [`SNAP_FIXES`].
fn no_pivot_hint(e: &SnapSyncError, left: Duration) -> String {
    format!(
        "no usable peer for a pivot ({e}); trying another and waiting for a better one (gives up in {} s). {SNAP_FIXES}",
        left.as_secs()
    )
}

/// The group-commit interval of the store a `--state.disk` download writes: MDBX runs `SafeNoSync`
/// (a commit is not flushed) until the install calls `set_durable`. No block is
/// committed meanwhile, so the interval itself is never used.
const SNAP_UNSYNCED: Duration = Duration::from_secs(60);

/// Headers kept below an Ethereum pivot: BLOCKHASH reaches 256 back.
const ETH_WINDOW: u64 = 256;

/// Ethereum rules: the pivot is the finalized execution block of the operator's own consensus
/// client (`--snap.beacon`). No XDPoS anchor, gap pools or sign rows. Its header and the
/// [`ETH_WINDOW`] headers below are linked from a snap/1 peer, and the pivot's body and receipts are
/// checked against its header. Post-merge: the total difficulty is left at 0.
fn pivot_eth(d: &mut Drv<'_>, cfg: &Config, spec: &ChainSpec) -> R<Pivoted> {
    let url = cfg
        .sync
        .snap_beacon
        .as_deref()
        .ok_or_else(|| SnapSyncError::Io("--snap.beacon is required under --chain".into()))?;
    let fin = gaprpc::beacon_finalized_exec(url)
        .map_err(|e| SnapSyncError::Io(format!("--snap.beacon: {e}")))?;
    let src = d.src()?;
    let (pivot, hash) = match fin {
        gaprpc::Finalized::At(n, h) => (n, h),
        // the Gloas envelope is missing; the bid names the parent by hash only, so its
        // number comes from the peer's header for that hash (checked against the hash)
        gaprpc::Finalized::Hash(h) => {
            let x = d
                .headers_from(src, Origin::Hash(h), 1)?
                .into_iter()
                .next()
                .filter(|x| x.hash() == h && x.number > 0)
                .ok_or_else(|| bad(&src, format!("no header for the finalized bid parent {h}")))?;
            eprintln!(
                "snap: --snap.beacon has no envelope for the finalized block; pivot is its bid parent {} {h}",
                x.number
            );
            (x.number, h)
        }
    };
    let lo = pivot.saturating_sub(ETH_WINDOW - 1).max(1);
    let mut win: Vec<Header> = Vec::new();
    let mut n = lo;
    while n <= pivot {
        let batch = d.headers_from(src, Origin::Number(n), HEADERS.min(pivot - n + 1))?;
        if batch.is_empty() {
            return Err(bad(&src, format!("no headers from {n}")));
        }
        for x in batch {
            if x.number != n || win.last().is_some_and(|p| x.parent_hash != p.hash()) {
                return Err(bad(&src, format!("header {n} does not link")));
            }
            win.push(x);
            n += 1;
        }
    }
    let top = win
        .last()
        .filter(|h| h.hash() == hash)
        .cloned()
        .ok_or_else(|| {
            bad(
                &src,
                format!("its block {pivot} is not the finalized {hash}"),
            )
        })?;
    d.view.set_head(&top);
    let bodies = match d.eth(src, |id| Eth::GetBlockBodies {
        id,
        hashes: vec![hash],
    })? {
        Eth::BlockBodies { bodies, .. } => bodies,
        _ => vec![],
    };
    let receipts = d.receipts(src, vec![hash])?;
    let (Some(b), Some(r)) = (bodies.into_iter().next(), receipts.into_iter().next()) else {
        d.fault(&src);
        return Err(bad(&src, "no body or receipts for the pivot"));
    };
    let berr = |why: String| SnapSyncError::Block { number: pivot, why };
    let body = to_body(b).0;
    let receipts = receipts_of(&r).map_err(|e| berr(e.to_string()))?;
    let verifier = BodyVerifier::new(spec);
    verifier
        .verify_body(&top, &body)
        .map_err(|e| berr(e.to_string()))?;
    verifier
        .verify_receipts(&top, body.transactions.len(), &receipts)
        .map_err(|e| berr(e.to_string()))?;
    eprintln!(
        "snap: pivot block {pivot} {hash} state root {} (finalized at --snap.beacon); headers {lo}..={pivot} linked from peer {}",
        top.state_root,
        short(&src)
    );
    let now = now();
    let anchor = crate::eth_install::eth_anchor(spec, &top, now);
    xone_snap::gauge::pivot(anchor.number);
    Ok(Pivoted {
        anchor,
        td: U256::ZERO,
        pin_source: "consensus client finalized block (--snap.beacon)".into(),
        win,
        catchup: vec![],
        records: vec![Record {
            block: Block::new(top, body),
            receipts,
            diff: Default::default(),
            aux: Bytes::new(),
        }],
        side: Side::default(),
        now,
    })
}

fn pivot_once(d: &mut Drv<'_>, cfg: &Config, spec: &ChainSpec, pins: &[(u64, B256)]) -> R<Pivoted> {
    if spec.ethereum_rules {
        return pivot_eth(d, cfg, spec);
    }
    // ---- the head and the pivot
    let src = d.pivot_src().ok_or(SnapSyncError::NoSnap(Duration::ZERO))?;
    let (head_hash, rank, since) = d
        .known
        .get(&src)
        .map(|p| (p.head, p.rank, p.since))
        .ok_or_else(|| bad(&src, "gone"))?;
    let head = d
        .headers_from(src, Origin::Hash(head_hash), 1)?
        .into_iter()
        .next()
        .filter(|h| h.hash() == head_hash)
        .ok_or_else(|| bad(&src, "does not serve its own head"))?;
    let status = (head.number, rank);
    // the Status head is as old as the connection: go on to the peer's tip (a re-pivot, minutes
    // later, would otherwise pick the same stale pivot)
    let (head, head_hash) = advance(src, head, advance_cap(since.elapsed()), |n| {
        d.headers_from(src, Origin::Number(n), HEADERS)
    })?;
    d.view.set_head(&head);
    let top = head.number;
    let first_try = top.checked_sub(PIVOT_DEPTH).ok_or(SnapSyncError::NoPivot {
        from: top,
        last: "the chain is shorter than the pivot depth".into(),
    })?;
    // the window of the lowest pivot tried, plus the gap pools, which reach further than the
    // headers on no network but are checked anyway
    let lowest = first_try.saturating_sub(PIVOT_SEARCH);
    let plan_lo = plan_at(spec, lowest).map_err(|e| SnapSyncError::Io(e.to_string()))?;
    let lo = plan_lo
        .needs
        .iter()
        .map(|n| n.first)
        .min()
        .unwrap_or(lowest)
        .max(1);
    let mut headers: BTreeMap<u64, Header> = BTreeMap::new();
    let mut n = lo;
    while n <= top {
        let amount = HEADERS.min(top - n + 1);
        let batch = d.headers_from(src, Origin::Number(n), amount)?;
        if batch.is_empty() {
            return Err(bad(&src, format!("no headers from {n}")));
        }
        for x in batch {
            if x.number != n {
                return Err(bad(
                    &src,
                    format!("header {} where {n} was asked", x.number),
                ));
            }
            if let Some(p) = headers.get(&(n - 1)) {
                if x.parent_hash != p.hash() {
                    return Err(bad(&src, format!("header {n} does not link")));
                }
            }
            headers.insert(n, x);
            n += 1;
        }
    }
    if headers.get(&top).map(Header::hash) != Some(head_hash) {
        return Err(bad(&src, "the header run does not end at its head"));
    }
    // a pivot on the abandoned branch is refused before any state is asked for
    let required = cfg
        .required_blocks_of_chain(spec.chain_id)
        .map_err(|e| SnapSyncError::Io(e.to_string()))?;
    let lo_hash = headers.get(&lo).map(Header::hash).unwrap_or_default();
    check_required_run(&required, top, &headers, |n| {
        let own = d
            .headers_from(src, Origin::Number(n), 1)?
            .first()
            .filter(|h| h.number == n)
            .map(Header::hash);
        match own {
            Some(x) => Ok(Served::Hash(x)),
            // a snap-synced geth source has no header below its pivot (geth accepts that too)
            None => required_from_others(d, src, n, lo, lo_hash),
        }
    })?;
    eprintln!(
        "snap: head {top} {head_hash} from peer {}; headers {lo}..={top} downloaded and linked ({} headers)",
        short(&src),
        headers.len()
    );
    let get = |n: u64| headers.get(&n).cloned();
    let now = now();
    let mut last = String::new();
    let mut chosen: Option<(Anchor, String)> = None;
    for p in (lowest..=first_try).rev() {
        let a = match build_anchor(spec, &get, top, p, now, 3600) {
            Ok(a) => a,
            Err(e) => {
                last = e.to_string();
                continue;
            }
        };
        if spec.xdpos.v2.as_ref().is_none_or(|v| p <= v.switch_block) {
            return Err(SnapSyncError::V1(p));
        }
        let pv = &a.provenance;
        let (pins_now, source) = if pins.is_empty() {
            witness_kept(d, pv.switch_number, pv.switch_hash)?
        } else {
            (pins.to_vec(), "operator pins file".to_owned())
        };
        let ctx = Context {
            now,
            pins: &pins_now,
            max_age_cap: u64::MAX,
        };
        match verify_anchor(spec, &a, &ctx) {
            Ok(()) => {
                chosen = Some((a, source));
                break;
            }
            Err(AnchorError::NotPinned) if !pins.is_empty() => {
                return Err(stale_pins(p, pv.switch_number, &pins_now, cfg.state_disk()));
            }
            Err(e @ AnchorError::NotPinned) => return Err(SnapSyncError::Anchor(p, e)),
            Err(e) => last = e.to_string(),
        }
    }
    let Some((anchor, pin_source)) = chosen else {
        return Err(SnapSyncError::NoPivot {
            from: first_try,
            last,
        });
    };
    let pivot = anchor.number;
    let td = pivot_td(&headers, d.known.values().map(|p| (p.head, p.rank)), pivot);
    eprintln!(
        "snap: total difficulty {td} at the pivot (0: unknown), the value most peers' Statuses agree on through the linked headers; source peer {} gave td {} at block {}",
        short(&src),
        status.1,
        status.0
    );
    let pv = &anchor.provenance;
    eprintln!(
        "snap: pivot block {pivot} {} state root {} (head {top} - {}); anchor verified: switch {} {} with {} masternodes certifies it by the 3-chain to {}; pin: {pin_source}",
        anchor.hash,
        anchor.state_root,
        top - pivot,
        pv.switch_number,
        pv.switch_hash,
        pv.validators.len(),
        pivot + 3
    );

    // ---- the window: headers, bodies, receipts, signs
    let plan = plan_at(spec, pivot).map_err(|e| SnapSyncError::Io(e.to_string()))?;
    let floor = |c: Class| plan.of(c).next().map(|n| n.first);
    // every header the plan reads, the gap blocks included: what this node holds is also what a node
    // that snap-syncs from it reads from it, and the downloaded window starts there or lower
    let headers_first = plan
        .needs
        .iter()
        .map(|n| n.first)
        .min()
        .unwrap_or(pivot)
        .max(headers.keys().next().copied().unwrap_or(pivot))
        .min(pivot);
    let records_first = [Class::Body, Class::Receipt]
        .into_iter()
        .filter_map(floor)
        .min()
        .unwrap_or(pivot)
        .min(pivot)
        .max(headers_first);
    let win: Vec<Header> = (headers_first..=pivot)
        .map(|n| {
            headers.get(&n).cloned().ok_or(SnapSyncError::Block {
                number: n,
                why: "header not downloaded".into(),
            })
        })
        .collect::<R<_>>()?;
    let verifier = BodyVerifier::new(spec);
    let mut records = Vec::new();
    let mut side = Side::default();
    let wanted: Vec<&Header> = win.iter().filter(|h| h.number >= records_first).collect();
    // the blocks the last window already holds are not asked for again
    let (mut got_of, mut todo) = split_kept(&d.window_kept, wanted);
    let reused = got_of.len();
    let mut chunk_faults = 0u32;
    let pivot_src = src;
    while !todo.is_empty() {
        // the pivot source served the headers to its head, so it holds the window; another peer is
        // asked after it served a chunk that does not match
        let src = if chunk_faults == 0 {
            pivot_src
        } else {
            d.src()?
        };
        let chunk: Vec<&Header> = todo.iter().take(BODIES).copied().collect();
        let hashes: Vec<B256> = chunk.iter().map(|h| h.hash()).collect();
        let bodies = match d.eth(src, |id| Eth::GetBlockBodies {
            id,
            hashes: hashes.clone(),
        })? {
            Eth::BlockBodies { bodies, .. } => bodies,
            _ => vec![],
        };
        let receipts = d.receipts(src, hashes.clone())?;
        let got = bodies.len().min(receipts.len());
        if got == 0 {
            d.fault(&src);
            return Err(bad(&src, "no bodies or receipts for the window"));
        }
        // A peer may skip a block it does not have, which shifts every later body and receipt in
        // the answer against the hashes asked for. A body or receipt list that does not match its
        // header is that peer's fault, not the chain's: the chunk is dropped, the peer is charged
        // and the next pick (fewest faults) serves it again.
        let checked = check_chunk(&verifier, spec.chain_id, &chunk, bodies, receipts, got);
        let ok = match checked {
            Ok(ok) => ok,
            Err(e) => {
                d.fault(&src);
                chunk_faults += 1;
                eprintln!(
                "snap: peer {} served a body or receipts that do not match the header ({e}); asking another (fault {chunk_faults} of {MAX_PEER_FAILURES})",
                short(&src)
            );
                if chunk_faults > MAX_PEER_FAILURES {
                    return Err(e);
                }
                continue;
            }
        };
        let got = ok.len();
        for (header, body, receipts, signs) in ok {
            got_of.insert(header.number, (header, body, receipts, signs));
        }
        todo.drain(..got);
    }
    let mut kept = HashMap::with_capacity(got_of.len());
    for (_, (header, body, receipts, signs)) in got_of {
        kept.insert(
            header.hash(),
            (body.clone(), receipts.clone(), signs.clone()),
        );
        if !signs.is_empty() {
            side.signs.insert(header.number, signs);
        }
        records.push(Record {
            block: Block::new(header.clone(), body),
            receipts,
            diff: Default::default(),
            aux: Bytes::new(),
        });
    }
    d.window_kept = kept;
    eprintln!(
        "snap: window: headers {headers_first}..={pivot}, bodies and receipts {records_first}..={pivot} ({} blocks, {} with sign transactions, {reused} of them kept from the last window), each checked against its header",
        records.len(),
        side.signs.len()
    );

    // ---- the gap pools
    let scfg = client::Config::default();
    let k88 = keccak256(validator_0x88::ADDRESS);
    let mut replay = Replay::default();
    for need in plan.of(Class::GapSnapshot) {
        let g = need.first;
        let gerr = |why: String| SnapSyncError::Gap { number: g, why };
        if spec.xdpos.v2.as_ref().is_none_or(|v| g <= v.switch_block) {
            return Err(SnapSyncError::V1(pivot));
        }
        let root = headers
            .get(&g)
            .map(|h| h.state_root)
            .ok_or_else(|| gerr("header not downloaded".into()))?;
        let top = headers.keys().next_back().copied().unwrap_or(pivot);
        let pool = match gap_pool(d, cfg, &scfg, root, g, k88, top) {
            Ok(p) => p,
            // no state source, or one that no longer has the state: the epoch-switch headers of
            // the linked window carry the epoch's masternodes
            Err(e) if state_missing(&e) => {
                match header_pool(spec, pivot, g, |n| headers.get(&n).cloned()) {
                    Ok(hp) => {
                        eprintln!(
                            "snap: gap block {g}: state not available, using the masternode list of switch header {} (hash-chain authenticated from the anchor)",
                            hp.switch
                        );
                        side.header_gaps.insert(g);
                        hp.masternodes
                    }
                    // the pool itself, walked back from the pivot's 0x88 state
                    Err(why) => {
                        eprintln!(
                            "snap: gap block {g}: state not available and no header fallback ({why}); walking the pivot's 0x88 state back to it"
                        );
                        replay_pool(
                            d,
                            &mut replay,
                            ReplayAt {
                                spec,
                                verifier: &verifier,
                                scfg: &scfg,
                                k88,
                                root: anchor.state_root,
                                pivot,
                                g,
                                src: pivot_src,
                            },
                            &headers,
                            &records,
                        )
                        .map_err(|r| {
                            eprintln!("snap: gap block {g}: the walk back failed: {r}");
                            // the source left during the walk, or no longer serves the
                            // pivot's root: a fault of that peer, so a fresh pivot is tried (with
                            // another peer, or this one after its cool-down) instead of ending the
                            // sync; the message keeps what would end it ({e})
                            let left = if d.known.contains_key(&pivot_src) {
                                ""
                            } else {
                                "left; "
                            };
                            bad(
                                &pivot_src,
                                format!("{left}the walk back of gap block {g} failed: {r} ({e})"),
                            )
                        })?
                    }
                }
            }
            Err(e) => return Err(e),
        };
        side.gaps.insert(g, pool);
    }
    let catchup: Vec<Header> = ((pivot + 1)..=top)
        .map(|n| {
            headers.get(&n).cloned().ok_or(SnapSyncError::Block {
                number: n,
                why: "header not downloaded".into(),
            })
        })
        .collect::<R<_>>()?;
    xone_snap::gauge::pivot(anchor.number);
    Ok(Pivoted {
        anchor,
        td,
        pin_source,
        win,
        catchup,
        records,
        side,
        now,
    })
}

/// What one window block holds once its body and receipts match its header.
type Checked<'a> = (&'a Header, Body, Vec<Bytes>, Vec<SignRow>);

/// The first `got` answers of one chunk, each checked against the header it was asked for.
fn check_chunk<'a>(
    verifier: &BodyVerifier,
    chain_id: u64,
    chunk: &[&'a Header],
    bodies: Vec<BlockBody>,
    receipts: Vec<Raw>,
    got: usize,
) -> R<Vec<Checked<'a>>> {
    chunk
        .iter()
        .zip(bodies)
        .zip(receipts)
        .take(got)
        .map(|((header, b), r)| {
            let number = header.number;
            let berr = |why: String| SnapSyncError::Block { number, why };
            let body = to_body(b).0;
            let receipts = receipts_of(&r).map_err(|e| berr(e.to_string()))?;
            verifier
                .verify_body(header, &body)
                .map_err(|e| berr(e.to_string()))?;
            verifier
                .verify_receipts(header, body.transactions.len(), &receipts)
                .map_err(|e| berr(e.to_string()))?;
            let signs = signs_of(chain_id, number, &body, &receipts)?;
            Ok((*header, body, receipts, signs))
        })
        .collect()
}

/// what the walk back of the 0x88 state keeps across the gap blocks of one pivot.
#[derive(Default)]
struct Replay {
    /// The pivot's 0x88 account and storage, proven over snap/1 against the pivot's state root.
    pivot: Option<(Account, BTreeMap<B256, U256>)>,
    /// Receipts of blocks below the window, checked against their headers.
    receipts: BTreeMap<u64, Vec<Bytes>>,
}

struct ReplayAt<'a> {
    spec: &'a ChainSpec,
    verifier: &'a BodyVerifier<'a>,
    scfg: &'a client::Config,
    k88: B256,
    root: B256,
    pivot: u64,
    g: u64,
    src: PeerId,
}

/// The 0x88 pool of gap block `g` from the pivot's 0x88 state and the 0x88 events of the blocks
/// `g + 1 ..= pivot` ([`super::gapreplay::undo`]), checked against the first epoch-switch header it
/// feeds when that header is at or below the pivot. Every input is proven: the state against the
/// pivot's root, each receipt list against its header, each header by the hash chain.
fn replay_pool(
    d: &mut Drv<'_>,
    rp: &mut Replay,
    at: ReplayAt<'_>,
    headers: &BTreeMap<u64, Header>,
    records: &[Record],
) -> Result<Vec<Address>, String> {
    let ReplayAt {
        spec,
        verifier,
        scfg,
        k88,
        root,
        pivot,
        g,
        src,
    } = at;
    if rp.pivot.is_none() {
        let got = client::account_at(&mut Src(d, false), scfg, root, k88)
            .map_err(|e| format!("the 0x88 account at the pivot: {e}"))?
            .ok_or("no 0x88 account at the pivot")?;
        eprintln!(
            "snap: 0x88 account and {} slots of the pivot {pivot} proven over snap/1 against its state root",
            got.1.len()
        );
        rp.pivot = Some(got);
    }
    let by_number: BTreeMap<u64, &Vec<Bytes>> = records
        .iter()
        .map(|r| (r.block.header.number, &r.receipts))
        .collect();
    let first_held = by_number.keys().next().copied().unwrap_or(pivot + 1);
    let missing: Vec<&Header> = (g + 1..first_held)
        .filter(|n| !rp.receipts.contains_key(n))
        .map(|n| headers.get(&n).ok_or(format!("header {n} not downloaded")))
        .collect::<Result<_, _>>()?;
    if !missing.is_empty() {
        let n = missing.len();
        let got = receipts_below(d, verifier, spec.chain_id, &missing, src)
            .map_err(|e| format!("receipts below the window: {e}"))?;
        eprintln!(
            "snap: gap block {g}: receipts of {n} blocks below the window, each checked against its header"
        );
        rp.receipts.extend(got);
    }
    let (account, slots) = rp.pivot.clone().ok_or("no pivot state")?;
    let mut slots = slots;
    let mut logs = Vec::new();
    for n in (g + 1..=pivot).rev() {
        let raw = by_number
            .get(&n)
            .copied()
            .or_else(|| rp.receipts.get(&n))
            .ok_or(format!("receipts of block {n} not held"))?;
        let mut rs = raw
            .iter()
            .map(|r| Receipt::decode(r).map_err(|e| format!("receipt of block {n}: {e}")))
            .collect::<Result<Vec<_>, _>>()?;
        rs.reverse();
        for r in rs {
            logs.extend(r.logs.into_iter().rev());
        }
    }
    let u = super::gapreplay::undo(&mut slots, &logs)?;
    let pool = gap_snapshot::build(&One { account, slots }, g)
        .map_err(|e| e.to_string())?
        .candidates;
    if pool.is_empty() {
        return Err("an empty pool".into());
    }
    let x = &spec.xdpos;
    let v2 = x.v2.as_ref().ok_or("no V2 section")?;
    let from = g.saturating_add(x.gap);
    let to = from.saturating_add(x.epoch.saturating_sub(1)).min(pivot);
    let mut checked = None;
    for n in from..=to {
        let Some(h) = headers.get(&n) else { break };
        if !matches!(epoch_switch::of_header(v2, x.epoch, h), Ok((true, _))) {
            continue;
        }
        let seated = addresses(&h.validators);
        if !super::gapreplay::agrees(&pool, &seated, &addresses(&h.penalties)) {
            return Err(format!(
                "the pool walked back does not seat the {} masternodes of switch header {n}",
                seated.len()
            ));
        }
        checked = Some(n);
        break;
    }
    eprintln!(
        "snap: gap block {g}: 0x88 pool of {} candidates walked back from the pivot over {} blocks ({} proposals, {} votes, {} unvotes undone, {} other 0x88 logs); {}",
        pool.len(),
        pivot - g,
        u.proposals,
        u.votes,
        u.unvotes,
        u.other,
        checked.map_or("its switch is above the pivot and is checked by execution".to_string(), |n| format!("it seats the masternodes of switch header {n}"))
    );
    Ok(pool)
}

/// Bodies and receipts of `todo` from peers, each checked against its header; the receipts kept.
fn receipts_below(
    d: &mut Drv<'_>,
    verifier: &BodyVerifier,
    chain_id: u64,
    todo: &[&Header],
    first: PeerId,
) -> R<BTreeMap<u64, Vec<Bytes>>> {
    let mut out = BTreeMap::new();
    let mut todo = todo.to_vec();
    let mut faults = 0u32;
    while !todo.is_empty() {
        let src = if faults == 0 { first } else { d.src()? };
        let chunk: Vec<&Header> = todo.iter().take(BODIES).copied().collect();
        let hashes: Vec<B256> = chunk.iter().map(|h| h.hash()).collect();
        let bodies = match d.eth(src, |id| Eth::GetBlockBodies {
            id,
            hashes: hashes.clone(),
        })? {
            Eth::BlockBodies { bodies, .. } => bodies,
            _ => vec![],
        };
        let receipts = d.receipts(src, hashes.clone())?;
        let got = bodies.len().min(receipts.len());
        let checked = if got == 0 {
            Err(bad(&src, "no bodies or receipts"))
        } else {
            check_chunk(verifier, chain_id, &chunk, bodies, receipts, got)
        };
        match checked {
            Ok(ok) => {
                let n = ok.len();
                for (h, _, r, _) in ok {
                    out.insert(h.number, r);
                }
                todo.drain(..n);
            }
            Err(e) => {
                d.fault(&src);
                faults += 1;
                if faults > MAX_PEER_FAILURES {
                    return Err(e);
                }
            }
        }
    }
    Ok(out)
}

/// A gap pool failed because no source holds the state (none configured, or the RPC says it is gone),
/// not because a source lied or the transport broke.
fn state_missing(e: &SnapSyncError) -> bool {
    match e {
        SnapSyncError::GapSource { .. } | SnapSyncError::GapRpcPruned { .. } => true,
        SnapSyncError::Gap { why, .. } => gaprpc::state_unavailable(why),
        _ => false,
    }
}

/// The address behind `hash` from an xOne peer (xpre/1), kept only if it hashes to `hash`.
fn wide_preimage(d: &mut Drv<'_>, hash: B256) -> Option<Bytes> {
    for _ in 0..3 {
        let peer = d.pick(true)?;
        d.next_id += 1;
        let id = d.next_id;
        let req = preimage::Message::Get(GetPreimages {
            id,
            hashes: vec![hash],
        });
        let Ok((code, body)) = d.sub(peer, Sub::Xpre, req.code(), req.encode(), id) else {
            d.fault(&peer);
            continue;
        };
        if let Ok(preimage::Message::Answer(a)) = preimage::Message::decode(code, &body) {
            if let Some(p) = a
                .preimages
                .into_iter()
                .find(|p| p.len() == 20 && keccak256(p) == hash)
            {
                return Some(p);
            }
        }
        d.fault(&peer);
    }
    None
}

/// The pool of gap block `g` from its 0x88 state, in this order: an xOne peer over snap/1 (its window
/// keeps the state), else the archive RPC of `--snap.gap-rpc` with every proof verified against the
/// header's state root, else a typed error that names both. Never an empty pool.
fn gap_pool(
    d: &mut Drv<'_>,
    cfg: &Config,
    scfg: &client::Config,
    root: B256,
    g: u64,
    k88: B256,
    top: u64,
) -> R<Vec<Address>> {
    // the pool of a block and its state root is the same for every pivot (proven against that root)
    if let Some(p) = d.gap_pools.get(&(g, root)) {
        eprintln!(
            "snap: gap block {g} root {root}: the pool of {} candidates proven before is reused",
            p.len()
        );
        return Ok(p.clone());
    }
    let pool = gap_pool_proven(d, cfg, scfg, root, g, k88, top)?;
    d.gap_pools.insert((g, root), pool.clone());
    Ok(pool)
}

fn gap_pool_proven(
    d: &mut Drv<'_>,
    cfg: &Config,
    scfg: &client::Config,
    root: B256,
    g: u64,
    k88: B256,
    top: u64,
) -> R<Vec<Address>> {
    let gerr = |why: String| SnapSyncError::Gap { number: g, why };
    if !in_xone_window(top, g) {
        eprintln!(
            "snap: gap block {g}: {} blocks below the head {top}, past the snap/1 window of an xOne peer; not asked of xOne peers",
            top.saturating_sub(g)
        );
    } else if d.pick(true).is_some() {
        // with an RPC to fall back to, one failed request of the xOne peer is enough; a
        // silent peer otherwise holds the sync for `max_failures` rounds of timeouts
        let xcfg = if cfg.sync.snap_gap_rpc.is_some() {
            client::Config {
                max_failures: 1,
                ..*scfg
            }
        } else {
            *scfg
        };
        match client::account_at(&mut Src(d, true), &xcfg, root, k88) {
            Ok(Some((account, slots))) => {
                let n = slots.len();
                let pool = gap_snapshot::build(&One { account, slots }, g)
                    .map_err(|e| gerr(e.to_string()))?;
                eprintln!(
                    "snap: gap block {g} root {root}: 0x88 account and {n} slots proven over snap/1 from an xOne peer, {} candidates",
                    pool.candidates.len()
                );
                return Ok(pool.candidates);
            }
            Ok(None) => {
                eprintln!("snap: gap block {g}: the xOne peer has no 0x88 account at {root}")
            }
            Err(e) => eprintln!("snap: gap block {g}: the xOne peer did not serve it: {e}"),
        }
    }
    let Some(url) = &cfg.sync.snap_gap_rpc else {
        return Err(SnapSyncError::GapSource { number: g });
    };
    let mut rpc = gaprpc::Rpc::new(url, g).map_err(|e| gerr(format!("--snap.gap-rpc: {e}")))?;
    let pool = gaprpc::pool(&mut rpc, root, g).map_err(|e| {
        if gaprpc::state_unavailable(&e) {
            SnapSyncError::GapRpcPruned {
                number: g,
                below: top.saturating_sub(g),
                host: gaprpc::host_of(url),
                why: e,
            }
        } else {
            gerr(format!("--snap.gap-rpc: {e}"))
        }
    })?;
    eprintln!(
        "snap: gap block {g} root {root}: 0x88 pool of {} candidates, {} eth_getProof requests, every proof verified against the header's state root",
        pool.len(),
        rpc.requests
    );
    Ok(pool)
}

/// on a network whose rules read the 0x88 candidate pool, ask the `--snap.gap-rpc` node for
/// the 0x88 state one epoch below its head before any download. The gap blocks of a pivot are about
/// three epochs below the head, so a node without state one epoch back cannot serve them and is not
/// asked again: true when it answers "state not available", and the gap phase then takes
/// its pools from the other sources, the walk back from the pivot's 0x88 state included. A node
/// that cannot be reached, or answers anything else, is left to the gap phase.
fn gap_rpc_preflight(cfg: &Config, spec: &ChainSpec) -> bool {
    let Some(url) = &cfg.sync.snap_gap_rpc else {
        return false;
    };
    let depth = spec.xdpos.epoch.max(1);
    let host = gaprpc::host_of(url);
    match gaprpc::probe_state(url, depth, |head| {
        xone_sync::bootstrap::retention::pool_needed(spec.xdpos.v2.as_ref(), head)
    }) {
        Ok(None) => false,
        Ok(Some((head, n))) => {
            eprintln!(
                "snap: --snap.gap-rpc {host} holds the 0x88 state at block {n} ({depth} blocks below its head {head})"
            );
            false
        }
        Err(gaprpc::Probe::Pruned { head, number, why }) => {
            eprintln!(
                "snap: --snap.gap-rpc {host} has no 0x88 state at block {number} ({} blocks below its head {head}): {why}; it is not asked for gap pools",
                head.saturating_sub(number)
            );
            true
        }
        Err(gaprpc::Probe::Other(e)) => {
            eprintln!("snap: --snap.gap-rpc {host}: state check skipped: {e}");
            false
        }
    }
}

/// Blocks a serving xOne peer's head may be ahead of the head this sync linked.
const WINDOW_MARGIN: u64 = 32;

/// Whether an xOne peer on disk state still serves the state of block `g` from its window when the
/// head is `top`: a root past it is answered empty, and each such ask counts as a no-data
/// answer of the download.
fn in_xone_window(top: u64, g: u64) -> bool {
    top.saturating_sub(g) + WINDOW_MARGIN <= super::snap::DISK_WINDOW
}

/// Peers asked for a required block the source does not hold, at most.
const REQUIRED_ASKS: usize = 8;

/// What a required height `n` below the run gave: the hash a peer serves, or none, with the number
/// of other distinct node ids (not the source) whose header at the run's low end is the source's.
enum Served {
    Hash(B256),
    Unserved { agree: usize },
}

/// The hash at required height `n` from another peer, when the source does not hold it (a
/// snap-synced geth has no headers below its pivot). Only a peer whose canonical header at `lo`
/// is ours counts: it holds `n` and our run on one chain. With no such hash, the number of those
/// peers is returned: each confirms the source's chain at `lo`, though none holds `n`.
fn required_from_others(d: &mut Drv<'_>, src: PeerId, n: u64, lo: u64, lo_hash: B256) -> R<Served> {
    let ids: Vec<PeerId> = d.known.keys().copied().filter(|p| *p != src).collect();
    let mut answers = Vec::new();
    for p in ids.into_iter().take(REQUIRED_ASKS) {
        let mut one = |o: u64| match d.headers_from(p, Origin::Number(o), 1) {
            Ok(h) => Ok(h.first().filter(|h| h.number == o).map(Header::hash)),
            Err(SnapSyncError::Stopped) => Err(SnapSyncError::Stopped),
            Err(_) => Ok(None),
        };
        let at_lo = one(lo)?;
        let at_n = if at_lo == Some(lo_hash) {
            one(n)?
        } else {
            None
        };
        answers.push((p, at_lo, at_n));
    }
    let got = pick_required(lo_hash, &answers);
    let agree = agreeing(lo_hash, src, &answers);
    match &got {
        Some((who, x)) => eprintln!(
            "snap: required block {n}: the source does not hold it; peer {} serves {x} on our chain",
            short(who)
        ),
        None => eprintln!(
            "snap: required block {n}: neither the source nor {} other peer(s) on our chain serve it; {agree} of them confirm the source's header at {lo}",
            answers.len()
        ),
    }
    Ok(match got {
        Some((_, x)) => Served::Hash(x),
        None => Served::Unserved { agree },
    })
}

/// How many distinct node ids among `answers` (`PeerId`, hash at `lo`, hash at `n`) carry the
/// source's hash at `lo`. The count is by node id (the 64-byte enode public key), not by
/// connection or by the short log id: one node that reconnects, or that appears twice, counts
/// once, and the source's own id never counts even under another connection.
fn agreeing(lo_hash: B256, src: PeerId, answers: &[(PeerId, Option<B256>, Option<B256>)]) -> usize {
    answers
        .iter()
        .filter(|(who, at_lo, _)| *who != src && *at_lo == Some(lo_hash))
        .map(|(who, _, _)| *who)
        .collect::<HashSet<_>>()
        .len()
}

/// The first answer `(peer, hash at lo, hash at n)` whose `lo` hash is ours and that holds `n`.
fn pick_required(
    lo_hash: B256,
    answers: &[(PeerId, Option<B256>, Option<B256>)],
) -> Option<(PeerId, B256)> {
    answers.iter().find_map(|(who, at_lo, at_n)| {
        (*at_lo == Some(lo_hash)).then_some(())?;
        at_n.map(|x| (*who, x))
    })
}

/// Every required height at or below `top` must carry its hash in the chain that ends at `top`:
/// from `headers` where they reach, else as the source or another peer serves it (`fetch`).
///
/// - A served hash that differs from the required one is always [`SnapSyncError::RequiredBlock`]
///   (fatal, not a peer fault): it is never downgraded to a warning.
/// - A height below the lowest header of the run that no peer serves is skipped with a log line,
///   as geth does for a peer that has not reached the height (a snap-synced peer keeps no headers
///   below its own pivot; Apothem's 83665617 is about 2.5M blocks below a current tip), but only
///   when at least one other distinct node id confirms the source's header at the run's low
///   end. The anchor does not separate Apothem's post-reset chain from the abandoned branch: the
///   masternode set is read from the switch header the source sent (`verify_anchor`,
///   `xone-sync/src/bootstrap/anchor.rs:214`, `:297`), whose pin is a vote of the connected peers (`witness`,
///   `tally`) unless the operator gives `--snap.pins`, the genesis hash and V2 switch block (56,828,700) are the same on both branches
///   (83,665,617 is above the switch), and the total difficulty of the pivot is only logged.
///   The one fixed hash that tells the branches apart is the required block. Without a second
///   peer on the source's chain nothing else vouches for the source: that is
///   [`SnapSyncError::RequiredMissing`] (a peer fault, retried with another source).
/// - A height inside the run's window that the run lacks is also [`SnapSyncError::RequiredMissing`].
fn check_required_run(
    required: &[(u64, B256)],
    top: u64,
    headers: &BTreeMap<u64, Header>,
    mut fetch: impl FnMut(u64) -> R<Served>,
) -> R<()> {
    // the lowest header of the run: heights below it are outside the window
    let lo = headers.keys().next().copied().unwrap_or(1);
    for &(n, want) in required.iter().filter(|(n, _)| *n <= top) {
        let got = match headers.get(&n) {
            Some(h) => h.hash(),
            None => match fetch(n)? {
                Served::Hash(x) => x,
                Served::Unserved { agree } if n < lo && agree > 0 => {
                    eprintln!(
                        "snap: required block {n} is below the downloaded headers ({lo}..={top}) and no peer serves it; \
                         not checked ({agree} other peer(s) confirm the source's header at {lo}; a hash that a peer serves at {n} is still refused)"
                    );
                    continue;
                }
                Served::Unserved { .. } if n < lo => {
                    return Err(SnapSyncError::RequiredMissing {
                        number: n,
                        why: "no peer serves it and no second peer confirms the source's chain",
                    })
                }
                Served::Unserved { .. } => {
                    return Err(SnapSyncError::RequiredMissing {
                        number: n,
                        why: "it is inside the downloaded headers but the source's run lacks it",
                    })
                }
            },
        };
        xone_chainspec::check_required(&[(n, want)], n, got)?;
    }
    Ok(())
}

/// The blocks of `wanted` that `kept` holds by hash (checked against that same header before), by
/// number, and the rest, still to fetch, in order.
fn split_kept<'a>(
    kept: &HashMap<B256, (Body, Vec<Bytes>, Vec<SignRow>)>,
    wanted: Vec<&'a Header>,
) -> (BTreeMap<u64, Checked<'a>>, Vec<&'a Header>) {
    let mut got = BTreeMap::new();
    let mut todo = Vec::new();
    for h in wanted {
        match kept.get(&h.hash()) {
            Some((body, receipts, signs)) => {
                got.insert(h.number, (h, body.clone(), receipts.clone(), signs.clone()));
            }
            None => todo.push(h),
        }
    }
    (got, todo)
}

/// The value of `key` in `cache`, else `make`'s, kept for the next ask.
fn cached<K: std::hash::Hash + Eq, V: Clone>(
    cache: &mut HashMap<K, V>,
    key: K,
    make: impl FnOnce() -> R<V>,
) -> R<(V, bool)> {
    if let Some(v) = cache.get(&key) {
        return Ok((v.clone(), true));
    }
    let v = make()?;
    cache.insert(key, v.clone());
    Ok((v, false))
}

/// [`witness`], once per switch header: a pivot that moves under the same switch reuses the
/// vote taken for it.
fn witness_kept(d: &mut Drv<'_>, number: u64, hash: B256) -> R<(Vec<(u64, B256)>, String)> {
    let mut seen = std::mem::take(&mut d.witnessed);
    let r = cached(&mut seen, (number, hash), || {
        witness(d, number, hash).map(|(_, src)| src)
    });
    d.witnessed = seen;
    let (src, again) = r?;
    let src = if again {
        format!("{src} (witnessed at an earlier pivot)")
    } else {
        src
    };
    Ok((vec![(number, hash)], src))
}

/// The pin of the anchor (geth's trust in its peers' header chain): at least two peers serve the
/// switch header `hash` and more peers serve it than serve any other hash. Peers on another chain
/// (a stale release that forked off) are outvoted and reported, not fatal.
fn witness(d: &mut Drv<'_>, number: u64, hash: B256) -> R<(Vec<(u64, B256)>, String)> {
    // peers that connect late (the wait for the first snap peer returns as soon as two are there,
    // and one may be a stranger) get a minute to join the vote
    let give_up = Instant::now() + PEER_WAIT / 2;
    loop {
        // every peer is asked at once: a vote costs one round trip, not one per peer
        let ids: Vec<PeerId> = d.known.keys().copied().collect();
        let answers = d.header_of_all(&ids, number)?;
        let votes = votes_of(&d.peers.snapshot(), answers);
        match tally(number, hash, &votes) {
            Err(SnapSyncError::Witnesses { .. }) if Instant::now() < give_up => {
                let pause = Instant::now() + Duration::from_secs(5);
                while d.next(pause)?.is_some() {}
            }
            r => {
                let agree = r?;
                return Ok((
                    vec![(number, hash)],
                    format!("peers {} serve switch {number} {hash}", agree.join(",")),
                ));
            }
        }
    }
}

/// Whether `h` is the first header of an answer to a request from `origin`.
fn starts(h: &Header, origin: Option<Origin>) -> bool {
    match origin {
        Some(Origin::Number(n)) => h.number == n,
        Some(Origin::Hash(x)) => h.hash() == x,
        None => true,
    }
}

/// The answer `m` of `from` to a request for header `number` still in `wait` (peer, request id):
/// `Some` with the hash of its first header (`None` for an empty answer), and the peer leaves
/// `wait`. Any other message, one with another id, or a header of another number (a late answer
/// of a bare eth/100 peer) gives `None` and changes nothing.
fn take_header(
    wait: &mut HashMap<PeerId, Option<u64>>,
    from: &PeerId,
    m: &Eth,
    number: u64,
) -> Option<Option<B256>> {
    let Eth::BlockHeaders { id, headers } = m else {
        return None;
    };
    if wait.get(from) != Some(id) || headers.first().is_some_and(|h| h.number != number) {
        return None;
    }
    wait.remove(from);
    Some(headers.first().map(Header::hash))
}

/// The votes of `answers` (peer, hash served) for [`tally`]: only a peer we dialled,
/// or a trusted or static one, votes, since an inbound stranger picks itself; and a dialled peer's
/// network group (ASN, else /24 or /48) votes once per hash it serves, so sybil ids on one host
/// count once and cannot silence an honest member of the group that serves another hash. A
/// trusted or static peer, or one on a loopback or private address (a devnet), is a group of its
/// own.
fn votes_of(peers: &[PeerSnapshot], answers: Vec<(PeerId, B256)>) -> Vec<(String, B256)> {
    let mut groups = HashSet::new();
    answers
        .into_iter()
        .filter(|(id, x)| {
            let Some(p) = peers.iter().find(|p| p.id == *id) else {
                return false;
            };
            let chosen = p.trusted || p.r#static;
            if p.inbound && !chosen {
                return false;
            }
            let group = p
                .asn
                .map(xone_net::asmap::Group::Asn)
                .or_else(|| xone_net::asmap::group(None, p.remote?.ip()))
                .filter(|_| !chosen)
                .map_or_else(|| short(id), |g| format!("{g:?}"));
            groups.insert((group, *x))
        })
        .map(|(p, x)| (short(&p), x))
        .collect()
}

/// The peers of `votes` (peer, hash served) that serve `hash`, if they are at least two and outnumber
/// the peers that serve another hash.
fn tally(number: u64, hash: B256, votes: &[(String, B256)]) -> R<Vec<String>> {
    const NEED: usize = 2;
    let agree: Vec<String> = votes
        .iter()
        .filter(|(_, x)| *x == hash)
        .map(|(p, _)| p.clone())
        .collect();
    for (p, x) in votes.iter().filter(|(_, x)| *x != hash) {
        eprintln!("snap: peer {p} serves {x} for switch {number}, not {hash}; outvoted or refused");
    }
    let against = votes.len() - agree.len();
    if agree.len() < NEED {
        return Err(SnapSyncError::Witnesses {
            number,
            hash,
            have: agree.len(),
            need: NEED,
        });
    }
    if agree.len() <= against {
        let theirs = votes.iter().map(|(_, x)| *x).find(|x| *x != hash);
        return Err(SnapSyncError::Disputed {
            number,
            peer: format!("{against} peer(s)"),
            ours: hash,
            theirs: theirs.unwrap_or_default(),
        });
    }
    Ok(agree)
}

/// Optional post-pivot catch-up: apply verified BAL deltas when a source
/// is configured (`--snap.gap-rpc`) and the header commits a BAL. Pre-fork
/// headers, a missing source, or a refused delta leave the existing
/// execute-from-pivot+1 path in place. Full body and receipt checks stay.
fn apply_bal_catchup(
    d: &mut Drv<'_>,
    cfg: &Config,
    spec: &ChainSpec,
    store: &mut store::NodeStore,
    parent0: &Header,
    catchup: &[Header],
) -> Result<u64, SnapSyncError> {
    if catchup.is_empty() {
        return Ok(0);
    }
    if catchup[0].block_access_list_hash.is_none() {
        return Ok(0);
    }
    let url = match &cfg.sync.snap_gap_rpc {
        Some(u) => u,
        None => {
            eprintln!(
                "snap: BAL catch-up skipped (no --snap.gap-rpc); ordinary execution from {}",
                parent0.number + 1
            );
            return Ok(0);
        }
    };
    let mut rpc = gaprpc::Rpc::new(url, catchup[0].number).map_err(SnapSyncError::Io)?;
    let (head_n, head_h) = Store::head(store);
    if head_h != parent0.hash() || head_n != parent0.number {
        return Ok(0);
    }
    let rows = store
        .state_rows(head_h)
        .map_err(|e| SnapSyncError::Io(e.to_string()))?;
    let mut state = LiveState::default();
    for (h, a) in rows.accounts {
        state.accounts.insert(h, a);
    }
    for (ha, hs, v) in rows.storage {
        if !v.is_zero() {
            state.storage.entry(ha).or_default().insert(hs, v);
        }
    }
    let recs = window_records(d, spec, catchup)?;
    let mut parent = parent0.clone();
    let mut applied = 0u64;
    for rec in recs {
        let header = rec.block.header.clone();
        let raw = match rpc.raw_block_access_list(header.hash()) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("snap: BAL catch-up stopped at {}: {e}", header.number);
                break;
            }
        };
        let diff = match try_apply_bal_block(&parent, &header, &raw, &mut state) {
            Ok(d) => d,
            Err(BalRefuse::Prefork) => break,
            Err(e) => {
                eprintln!("snap: BAL catch-up refused at {}: {e}", header.number);
                break;
            }
        };
        let all_codes: Vec<_> = state.codes.iter().map(|(h, c)| (*h, c.clone())).collect();
        store
            .put_codes(all_codes)
            .map_err(|e| SnapSyncError::Io(e.to_string()))?;
        let rec = Record {
            block: rec.block,
            receipts: rec.receipts,
            diff,
            aux: Bytes::new(),
        };
        let committed = store.committed();
        store
            .commit_block(&rec, committed)
            .map_err(|e| SnapSyncError::Io(e.to_string()))?;
        parent = header;
        applied += 1;
    }
    Ok(applied)
}

/// Bodies and receipts for `headers`, each checked against its header, same as the pivot window.
fn window_records(d: &mut Drv<'_>, spec: &ChainSpec, headers: &[Header]) -> R<Vec<Record>> {
    let verifier = BodyVerifier::new(spec);
    let mut records = Vec::new();
    let mut todo: Vec<&Header> = headers.iter().collect();
    while !todo.is_empty() {
        let src = d.src()?;
        let chunk: Vec<&Header> = todo.iter().take(BODIES).copied().collect();
        let hashes: Vec<B256> = chunk.iter().map(|h| h.hash()).collect();
        let bodies = match d.eth(src, |id| Eth::GetBlockBodies {
            id,
            hashes: hashes.clone(),
        })? {
            Eth::BlockBodies { bodies, .. } => bodies,
            _ => vec![],
        };
        let receipts = d.receipts(src, hashes.clone())?;
        let got = bodies.len().min(receipts.len());
        if got == 0 {
            d.fault(&src);
            return Err(bad(&src, "no bodies or receipts for BAL catch-up"));
        }
        for ((header, b), r) in chunk.iter().zip(bodies).zip(receipts).take(got) {
            let number = header.number;
            let berr = |why: String| SnapSyncError::Block { number, why };
            let body = to_body(b).0;
            let receipts = receipts_of(&r).map_err(|e| berr(e.to_string()))?;
            verifier
                .verify_body(header, &body)
                .map_err(|e| berr(e.to_string()))?;
            verifier
                .verify_receipts(header, body.transactions.len(), &receipts)
                .map_err(|e| berr(e.to_string()))?;
            records.push(Record {
                block: Block::new((*header).clone(), body),
                receipts,
                diff: Default::default(),
                aux: Bytes::new(),
            });
        }
        todo.drain(..got);
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a receipts answer whose last list is cut short keeps the whole lists before
    /// it; the cut block is asked for again instead of failing its receipts root.
    #[test]
    fn audit_xor_hunt_082_a_cut_receipts_list_is_dropped() {
        let r = |b: u8| Raw(Bytes::from(vec![b]));
        assert_eq!(whole_receipts(vec![r(1), r(2)], true), vec![r(1)]);
        assert_eq!(whole_receipts(vec![r(1), r(2)], false), vec![r(1), r(2)]);
        assert!(whole_receipts(vec![], true).is_empty());
    }

    /// the dump of a proof fault holds a bounded prefix of the answer, and the
    /// formatting stops at the cap instead of printing all of it.
    #[test]
    fn audit_xor_hunt_081_a_proof_fault_dump_is_bounded() {
        struct Count<'a>(&'a std::cell::Cell<usize>);
        impl std::fmt::Debug for Count<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.set(self.0.get() + 1);
                f.write_str("0123456789")
            }
        }
        let n = std::cell::Cell::new(0);
        let big: Vec<Count<'_>> = (0..100_000).map(|_| Count(&n)).collect();
        let out = debug_prefix(&big, DUMP_MAX);
        assert_eq!(out.len(), DUMP_MAX);
        assert!(n.get() < 10_000, "formatted {} of 100,000 items", n.get());
        assert_eq!(debug_prefix(&"é", 2), "\"");
        assert_eq!(debug_prefix(&7u8, DUMP_MAX), "7");
    }

    /// a peer that answers every header request with a full linked batch made the
    /// pivot walk run for ever. The walk stops at its cap with a fault on the peer; a peer that
    /// ends its chain within the cap gives its tip.
    #[test]
    fn audit_xor_hunt_038_the_pivot_walk_ends_on_an_endless_peer() {
        let src = PeerId::repeat_byte(5);
        let linked = |head: &mut Header, n: u64, tip: u64| {
            let mut out = Vec::new();
            for k in n..(n + HEADERS).min(tip.saturating_add(1)) {
                let x = Header {
                    number: k,
                    parent_hash: head.hash(),
                    ..Header::default()
                };
                *head = x.clone();
                out.push(x);
            }
            Ok(out)
        };
        let start = Header::default();
        let cap = advance_cap(Duration::from_secs(60));
        let mut last = start.clone();
        let mut asked = 0u64;
        let r = advance(src, start.clone(), cap, |n| {
            asked += 1;
            assert!(asked < 1000, "the walk does not end");
            linked(&mut last, n, u64::MAX)
        });
        assert!(matches!(r, Err(SnapSyncError::Peer { .. })), "{r:?}");
        let mut last = start.clone();
        let (tip, hash) = advance(src, start, cap, |n| linked(&mut last, n, 500)).unwrap();
        assert_eq!((tip.number, hash), (500, tip.hash()));
    }

    /// a moved pivot asks only for the window blocks the last window did not hold, by hash:
    /// a block whose header changed (another branch) is asked for again.
    #[test]
    fn a_moved_window_asks_only_for_the_blocks_it_adds() {
        let header = |n: u64, extra: u8| Header {
            number: n,
            extra_data: vec![extra].into(),
            ..Header::default()
        };
        let old: Vec<Header> = (100..110).map(|n| header(n, 0)).collect();
        let mut kept = HashMap::new();
        for h in &old {
            kept.insert(
                h.hash(),
                (
                    Body::default(),
                    vec![Bytes::from(vec![h.number as u8])],
                    vec![],
                ),
            );
        }
        // the next window: 105..=114, with 107 now on another branch
        let new: Vec<Header> = (105..115).map(|n| header(n, u8::from(n == 107))).collect();
        let (got, todo) = split_kept(&kept, new.iter().collect());
        assert_eq!(
            got.keys().copied().collect::<Vec<_>>(),
            vec![105, 106, 108, 109]
        );
        assert_eq!(got[&108].2, vec![Bytes::from(vec![108u8])]);
        assert_eq!(
            todo.iter().map(|h| h.number).collect::<Vec<_>>(),
            vec![107, 110, 111, 112, 113, 114]
        );
        // a first window holds nothing
        let (got, todo) = split_kept(&HashMap::new(), new.iter().collect());
        assert!(got.is_empty());
        assert_eq!(todo.len(), 10);
    }

    /// the switch vote asks every peer at once; each answer is matched to its peer and
    /// request id, an empty one counts as no vote, and a stray message changes nothing.
    #[test]
    fn a_parallel_vote_matches_each_answer_to_its_peer_and_id() {
        let (a, b, c) = (
            PeerId::repeat_byte(1),
            PeerId::repeat_byte(2),
            PeerId::repeat_byte(3),
        );
        let mut wait: HashMap<PeerId, Option<u64>> = [(a, Some(7)), (b, None), (c, Some(9))]
            .into_iter()
            .collect();
        let h = Header {
            number: 900,
            ..Default::default()
        };
        let answer = |id, headers: Vec<Header>| Eth::BlockHeaders { id, headers };
        // another id, a peer not asked, and another message kind are ignored
        assert_eq!(
            take_header(&mut wait, &a, &answer(Some(8), vec![h.clone()]), 900),
            None
        );
        let stranger = PeerId::repeat_byte(4);
        assert_eq!(
            take_header(&mut wait, &stranger, &answer(Some(7), vec![h.clone()]), 900),
            None
        );
        assert_eq!(
            take_header(&mut wait, &a, &Eth::NewBlockHashes(vec![]), 900),
            None
        );
        assert_eq!(wait.len(), 3);
        // answers in any order, unframed (eth/100) too
        assert_eq!(
            take_header(&mut wait, &c, &answer(Some(9), vec![]), 900),
            Some(None)
        );
        assert_eq!(
            take_header(&mut wait, &b, &answer(None, vec![h.clone()]), 900),
            Some(Some(h.hash()))
        );
        assert_eq!(
            take_header(&mut wait, &a, &answer(Some(7), vec![h.clone()]), 900),
            Some(Some(h.hash()))
        );
        assert!(wait.is_empty());
        // a late bare answer for another number is not the vote for this one
        let mut late: HashMap<PeerId, Option<u64>> = [(b, None)].into_iter().collect();
        let old = Header {
            number: 899,
            ..Default::default()
        };
        assert_eq!(
            take_header(&mut late, &b, &answer(None, vec![old]), 900),
            None
        );
        assert_eq!(late.len(), 1);
        assert!(starts(&h, Some(Origin::Number(900))));
        assert!(!starts(&h, Some(Origin::Number(899))));
        assert!(starts(&h, Some(Origin::Hash(h.hash()))));
        // a second answer of the same peer is not a second vote
        assert_eq!(
            take_header(&mut wait, &a, &answer(Some(7), vec![h]), 900),
            None
        );
    }

    /// a switch header is witnessed once; a failed vote is not kept and is asked again.
    #[test]
    fn a_switch_is_witnessed_once_and_a_failed_vote_is_asked_again() {
        let mut cache: HashMap<(u64, B256), String> = HashMap::new();
        let key = (900, B256::repeat_byte(1));
        let mut asks = 0;
        let r = cached(&mut cache, key, || {
            asks += 1;
            Err(SnapSyncError::Io("no votes".into()))
        });
        assert!(r.is_err());
        let (v, again) = cached(&mut cache, key, || {
            asks += 1;
            Ok("peers a,b".to_owned())
        })
        .unwrap();
        assert_eq!((v.as_str(), again), ("peers a,b", false));
        let (v, again) = cached(&mut cache, key, || {
            asks += 1;
            Ok("other".to_owned())
        })
        .unwrap();
        assert_eq!((v.as_str(), again), ("peers a,b", true));
        // another switch hash at the same number is its own vote
        let (_, again) = cached(&mut cache, (900, B256::repeat_byte(2)), || {
            asks += 1;
            Ok("peers c,d".to_owned())
        })
        .unwrap();
        assert!(!again);
        assert_eq!(asks, 3);
    }

    /// the gap blocks of a mainnet sync (heads and switch blocks of two fresh runs) are asked
    /// of xOne peers only inside their snap/1 window; the older ones go to `--snap.gap-rpc` at once.
    #[test]
    fn an_xdpos_pivot_root_moves_eight_blocks_before_geth_drops_it_and_never_on_ethereum_rules() {
        let apothem = xone_chainspec::Network::Apothem.spec();
        assert_eq!(apothem.xdpos.period, 2);
        // 128 layers less 8 blocks of 2 s
        assert_eq!(root_deadline(&apothem, 1_000), Some(1_000 + 240));
        let mut eth = apothem.clone();
        eth.ethereum_rules = true;
        assert_eq!(root_deadline(&eth, 1_000), None);
        let mut zero = apothem;
        zero.xdpos.period = 0;
        assert_eq!(root_deadline(&zero, 1_000), None);
    }

    #[test]
    fn gap_blocks_past_the_xone_window_are_not_asked_of_xone_peers() {
        for g in [109_728_450, 109_729_350, 109_730_250, 109_731_150] {
            assert!(!in_xone_window(109_731_611, g), "{g}");
        }
        assert!(in_xone_window(109_731_432, 109_731_150));
        assert!(in_xone_window(100, 100));
        assert!(in_xone_window(416, 0));
        assert!(!in_xone_window(417, 0));
    }

    /// `--snap.v2` decides whether the hello offers snap/2.
    #[test]
    fn snap_v2_flag_decides_the_snap2_offer() {
        let mut cfg = Config::default();
        let mut spec = xone_chainspec::apothem();
        let set = |c: &mut Config, v: &str| c.sync.snap_v2 = v.to_owned();
        assert_eq!(cfg.sync.snap_v2, "auto");
        // XDC never offers it on its own
        assert!(!offer_snap2(&cfg, &spec));
        set(&mut cfg, "on");
        assert!(offer_snap2(&cfg, &spec));
        set(&mut cfg, "off");
        spec.ethereum_rules = true;
        spec.amsterdam = xone_chainspec::ForkBlock::At(0);
        assert!(!offer_snap2(&cfg, &spec));
        // auto: an Ethereum chain with Amsterdam active
        set(&mut cfg, "auto");
        assert!(offer_snap2(&cfg, &spec));
        spec.amsterdam = xone_chainspec::ForkBlock::Unscheduled;
        assert!(!offer_snap2(&cfg, &spec));
    }

    use alloy_rlp::Encodable;

    /// the pivot's total difficulty is the Status td less the difficulty above the pivot
    /// (or plus the difficulty up to it, for a Status older than the pivot).
    #[test]
    fn the_pivot_td_is_the_status_td_through_the_linked_headers() {
        let headers: BTreeMap<u64, Header> = (10..=20)
            .map(|n| {
                let h = Header {
                    number: n,
                    difficulty: U256::from(if n < 15 { 3 } else { 1 }),
                    ..Default::default()
                };
                (n, h)
            })
            .collect();
        // a full node at 20 has td 100: 12..=20 add 3 * 3 + 6 * 1 = 15 above 11
        assert_eq!(td_at(&headers, (20, 100), 11), Some(U256::from(85)));
        assert_eq!(td_at(&headers, (11, 85), 20), Some(U256::from(100)));
        assert_eq!(td_at(&headers, (20, 100), 20), Some(U256::from(100)));
        // a header that is not held, a saturated td
        assert_eq!(td_at(&headers, (20, 100), 5), None);
        assert_eq!(td_at(&headers, (20, u64::MAX), 11), None);
    }

    /// one peer's Status cannot set the pivot td: the value most peers agree on wins, two liars
    /// lose to three honest peers, and with no two peers agreeing the td is 0 (unknown).
    #[test]
    fn the_pivot_td_needs_two_peers_to_agree() {
        let headers: BTreeMap<u64, Header> = (10..=20)
            .map(|n| {
                let h = Header {
                    number: n,
                    difficulty: U256::from(1),
                    ..Default::default()
                };
                (n, h)
            })
            .collect();
        let hash = |n: u64| headers[&n].hash();
        let lie = u64::MAX - 1;
        let honest = [(hash(18), 98), (hash(20), 100), (hash(19), 99)];
        // two liars (two node keys) against three honest peers: 95 at the pivot 15
        let all = honest
            .iter()
            .copied()
            .chain([(hash(20), lie), (hash(20), lie)]);
        assert_eq!(pivot_td(&headers, all, 15), U256::from(95));
        // a tie goes to the lower value
        let tie = honest[..2]
            .iter()
            .copied()
            .chain([(hash(20), lie), (hash(20), lie)]);
        assert_eq!(pivot_td(&headers, tie, 15), U256::from(95));
        // a lying source with one honest peer: no agreement, so unknown
        assert_eq!(
            pivot_td(&headers, [(hash(20), lie), (hash(20), 100)], 15),
            U256::ZERO
        );
        // a head outside the run does not count
        let off = [(B256::repeat_byte(9), 7), (hash(20), 100)];
        assert_eq!(pivot_td(&headers, off, 15), U256::ZERO);
        // one peer alone: unknown; a header not held: unknown
        assert_eq!(pivot_td(&headers, [(hash(20), 100)], 15), U256::ZERO);
        assert_eq!(pivot_td(&headers, honest, 5), U256::ZERO);
    }

    /// What `chain.rs` serves for `GetReceipts` is what the snap client reads back: a legacy
    /// receipt as its list, a typed one inside an RLP string.
    #[test]
    fn receipts_round_trip_through_the_wire() {
        let legacy = Receipt {
            tx_type: 0,
            post_state_or_status: vec![1u8].into(),
            cumulative_gas_used: 21_000,
            logs: vec![],
            frame: None,
        };
        let typed = Receipt {
            tx_type: 2,
            post_state_or_status: Bytes::new(),
            cumulative_gas_used: 42_000,
            logs: vec![],
            frame: None,
        };
        let enc: Vec<Bytes> = [legacy, typed]
            .iter()
            .map(|r| Bytes::from(r.encode_consensus()))
            .collect();
        let wire = super::super::chain::receipts_wire(&enc);
        let raw: Raw =
            alloy_rlp::decode_exact(alloy_rlp::encode(&wire)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(receipts_of(&raw).unwrap_or_else(|e| panic!("{e}")), enc);
        assert!(receipts_of(&Raw(vec![0x80].into())).is_err());
    }

    /// geth-XDC answers GetReceipts with eth/69's receipt (no bloom); the consensus encoding that
    /// the receipts root is computed over comes out the same as xOne's own form.
    #[test]
    fn an_eth69_receipt_becomes_the_consensus_receipt() {
        let log = alloy_primitives::Log::new_unchecked(
            alloy_primitives::Address::repeat_byte(7),
            vec![B256::repeat_byte(1)],
            Bytes::from_static(b"d"),
        );
        for (tx_type, status) in [(0u8, vec![1u8]), (2, vec![]), (0, vec![0x11; 32])] {
            let want = Receipt {
                tx_type,
                post_state_or_status: Bytes::from(status.clone()),
                cumulative_gas_used: 63_000,
                logs: vec![log.clone()],
                frame: None,
            };
            let mut inner = Vec::new();
            tx_type.encode(&mut inner);
            Bytes::from(status).encode(&mut inner);
            63_000u64.encode(&mut inner);
            vec![log.clone()].encode(&mut inner);
            let mut item = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: inner.len(),
            }
            .encode(&mut item);
            item.extend_from_slice(&inner);
            let got = receipt_of(&Raw(item.into())).unwrap();
            assert_eq!(got.to_vec(), want.encode_consensus());
        }
    }

    /// EIP-8141: the networking form of a frame receipt becomes its consensus encoding.
    #[test]
    fn an_eth69_frame_receipt_becomes_the_consensus_receipt() {
        use xone_evm::special::{FrameGasUsed, FrameReceipt, FrameTxReceipt};
        let frame = FrameTxReceipt {
            payer: alloy_primitives::Address::repeat_byte(9),
            frames: vec![FrameReceipt {
                status: 1,
                gas_used: FrameGasUsed {
                    execution: 5,
                    state: 0,
                },
                logs: vec![],
            }],
        };
        let want = Receipt {
            tx_type: 6,
            post_state_or_status: Bytes::new(),
            cumulative_gas_used: 70_000,
            logs: vec![],
            frame: Some(Box::new(frame)),
        };
        let item = want.encode_network();
        let got = receipt_of(&Raw(item.into())).unwrap();
        assert_eq!(got.to_vec(), want.encode_consensus());
    }

    #[test]
    fn only_a_missing_state_source_takes_the_header_fallback() {
        let gap = |why: &str| SnapSyncError::Gap {
            number: 7,
            why: why.into(),
        };
        assert!(state_missing(&SnapSyncError::GapSource { number: 7 }));
        // the pruned-RPC error still lets a network with a header fallback use it
        assert!(state_missing(&SnapSyncError::GapRpcPruned {
            number: 7,
            below: 2700,
            host: "rpc.example".into(),
            why: "rpc error: historical state 0xab is not available".into(),
        }));
        assert!(state_missing(&gap(
            "--snap.gap-rpc: rpc error: {\"code\":-32000,\"message\":\"state 0xab is not available\"}"
        )));
        assert!(state_missing(&gap(
            "--snap.gap-rpc: rpc error: {\"message\":\"missing trie node 12 (path )\"}"
        )));
        // a forged proof, a broken transport and a pool that builds no candidate still fail
        assert!(!state_missing(&gap(
            "--snap.gap-rpc: proof does not match the state root"
        )));
        assert!(!state_missing(&gap("--snap.gap-rpc: http HTTP/1.1 503")));
        assert!(!state_missing(&gap(
            "0x88 candidates of block 7 is not available"
        )));
        assert!(!state_missing(&SnapSyncError::Io("x".into())));
    }

    #[test]
    fn a_shifted_answer_is_refused_and_a_matching_one_is_taken() {
        use alloy_trie::EMPTY_ROOT_HASH;
        let spec = xone_chainspec::Network::Mainnet.spec();
        let verifier = BodyVerifier::new(&spec);
        let header = |n: u64| Header {
            number: n,
            tx_root: EMPTY_ROOT_HASH,
            receipt_root: EMPTY_ROOT_HASH,
            uncle_hash: keccak256([0xc0]),
            ..Header::default()
        };
        let (a, b) = (header(10), header(11));
        let empty = BlockBody {
            transactions: vec![],
            uncles: vec![],
            withdrawals: None,
        };
        // a body of another block (here: one that holds an uncle) answers the position of an empty one
        let other = BlockBody {
            uncles: vec![Header::default()],
            ..empty.clone()
        };
        let none = || Raw(Bytes::from_static(&[0xc0]));
        let ok = check_chunk(
            &verifier,
            50,
            &[&a, &b],
            vec![empty.clone(), empty.clone()],
            vec![none(), none()],
            2,
        )
        .unwrap();
        assert_eq!(ok.len(), 2);
        let e = check_chunk(
            &verifier,
            50,
            &[&a, &b],
            vec![empty, other],
            vec![none(), none()],
            2,
        )
        .err()
        .unwrap();
        assert!(matches!(e, SnapSyncError::Block { number: 11, .. }), "{e}");
    }

    /// XDC mainnet snap sync refuses to start without a pins file; the other
    /// XDC networks start with a warning; a pins file or Ethereum rules need neither.
    #[test]
    fn audit_sec1302_mainnet_snap_sync_needs_a_pins_file() {
        assert!(matches!(
            pin_policy(50, false, None),
            Err(SnapSyncError::PinsRequired)
        ));
        let msg = SnapSyncError::PinsRequired.to_string();
        assert!(msg.contains("--snap.pins") && msg.contains("Trust: the pins file"));
        assert!(matches!(pin_policy(50, false, Some(1)), Ok(None)));
        for testnet in [51, 551, 2040] {
            assert!(
                matches!(pin_policy(testnet, false, None), Ok(Some(w)) if w.contains("--snap.pins")),
                "chain {testnet}"
            );
            assert!(matches!(pin_policy(testnet, false, Some(1)), Ok(None)));
        }
        assert!(matches!(pin_policy(1, true, None), Ok(None)));
    }

    /// a pins file with no entries does not meet the XDC mainnet pin rule; the other
    /// XDC networks start with a warning that names the empty file.
    #[test]
    fn audit_gap1342_a_pins_file_with_no_entries_is_refused_on_mainnet() {
        assert!(matches!(
            pin_policy(50, false, Some(0)),
            Err(SnapSyncError::PinsEmpty)
        ));
        assert!(SnapSyncError::PinsEmpty.to_string().contains("no entries"));
        assert!(matches!(pin_policy(51, false, Some(0)), Ok(Some(w)) if w.contains("no entries")));
        assert!(matches!(pin_policy(1, true, Some(0)), Ok(None)));
        let dir = std::env::temp_dir().join(format!("xone-gap1342-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pins.txt");
        std::fs::write(&file, "# fill in before the start\n\n   \n").unwrap();
        let mut cfg = Config::default();
        cfg.sync.snap_pins = Some(file.clone());
        let pins = read_pins(&cfg).unwrap();
        assert_eq!(pins.as_ref().map(Vec::len), Some(0));
        assert!(matches!(
            pin_policy(50, false, pins.as_ref().map(Vec::len)),
            Err(SnapSyncError::PinsEmpty)
        ));
        std::fs::write(&file, format!("100 {:#x}\n", B256::repeat_byte(7))).unwrap();
        assert_eq!(read_pins(&cfg).unwrap().map(|p| p.len()), Some(1));
        assert!(read_pins(&Config::default()).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A pins file is good for one epoch; the state download re-pivots into later ones. Each pivot
    /// reads the file again. A refresh that names only a later epoch keeps a held pin whose number
    /// the file no longer lists, so a pivot still in the earlier epoch stays pinned. A file that is
    /// bad at that moment keeps the pins already held.
    #[test]
    fn a_repivot_reads_the_pins_file_again_and_a_bad_file_keeps_the_held_pins() {
        let dir = std::env::temp_dir().join(format!("xone-repin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pins.txt");
        let (e1, e2) = (
            (900u64, B256::repeat_byte(1)),
            (1800u64, B256::repeat_byte(2)),
        );
        let line = |p: (u64, B256)| format!("{} {:#x}\n", p.0, p.1);
        std::fs::write(&file, line(e1)).unwrap();
        let mut cfg = Config::default();
        cfg.sync.snap_pins = Some(file.clone());
        let held = read_pins(&cfg).unwrap().unwrap();
        assert_eq!(held, [e1]);
        // unchanged file: the same pins
        assert_eq!(reread_pins(&cfg, &held), [e1]);
        // the operator refreshes the file for the next epoch: that pin is used, and the earlier
        // one is kept so a pivot still in that epoch is still pinned
        std::fs::write(&file, line(e2)).unwrap();
        let now = reread_pins(&cfg, &held);
        assert_eq!(now, [e2, e1]);
        // a later write of the same number replaces only that pin's hash
        let e2b = (1800u64, B256::repeat_byte(3));
        std::fs::write(&file, line(e2b)).unwrap();
        let now = reread_pins(&cfg, &now);
        assert_eq!(now, [e2b, e1]);
        // a file with no entries, text that does not parse, or a file that is gone: the held pins stay
        std::fs::write(&file, "# being rewritten\n").unwrap();
        assert_eq!(reread_pins(&cfg, &now), [e2b, e1]);
        std::fs::write(&file, "not a pin\n").unwrap();
        assert_eq!(reread_pins(&cfg, &now), [e2b, e1]);
        std::fs::remove_file(&file).unwrap();
        assert_eq!(reread_pins(&cfg, &now), [e2b, e1]);
        // no --snap.pins: nothing to read again
        assert_eq!(reread_pins(&Config::default(), &now), [e2b, e1]);
        assert!(reread_pins(&Config::default(), &[]).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A pivot that moved past the newest pinned epoch, with a pins file that was not refreshed, is a
    /// clean stop with a message for the operator; once the file names the pivot's epoch-switch
    /// block, the same pivot is no longer refused for the pin. A pin of the right number with
    /// another hash does not count.
    #[test]
    fn a_pivot_past_the_pinned_epoch_stops_with_a_refresh_message_until_the_file_is_refreshed() {
        let dir = std::env::temp_dir().join(format!("xone-stale-pin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pins.txt");
        let spec = xone_chainspec::Network::Mainnet.spec();
        let (old, new) = (
            (900u64, B256::repeat_byte(1)),
            (1800u64, B256::repeat_byte(2)),
        );
        let anchor = Anchor {
            version: xone_sync::bootstrap::FORMAT_VERSION,
            chain_id: spec.chain_id,
            genesis_hash: spec.genesis_hash,
            number: 1860,
            hash: B256::repeat_byte(9),
            state_root: B256::repeat_byte(8),
            created_at: 1_000,
            max_age: 3_600,
            provenance: xone_sync::bootstrap::Provenance {
                switch_number: new.0,
                switch_hash: new.1,
                validators: vec![],
            },
            headers: vec![],
        };
        let check = |pins: &[(u64, B256)]| {
            verify_anchor(
                &spec,
                &anchor,
                &Context {
                    now: 1_000,
                    pins,
                    max_age_cap: u64::MAX,
                },
            )
        };
        let line = |p: (u64, B256)| format!("{} {:#x}\n", p.0, p.1);
        let mut cfg = Config::default();
        cfg.sync.snap_pins = Some(file.clone());
        // the start: the file names the epoch the sync began in
        std::fs::write(&file, line(old)).unwrap();
        let held = read_pins(&cfg).unwrap().unwrap();
        // the pivot moved on, the file did not: no pin covers it, and the sync stops with the message
        let pins = reread_pins(&cfg, &held);
        assert_eq!(check(&pins), Err(AnchorError::NotPinned));
        let e = stale_pins(anchor.number, new.0, &pins, true);
        assert!(matches!(e, SnapSyncError::PinsStale(_)));
        let text = e.to_string();
        for want in [
            "--snap.pins",
            "1860",
            "1800",
            "newest pin is block 900",
            "Refresh the file",
            "start again",
            "resumes from where it stopped",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
        assert!(!is_peer_fault(&e));
        // without --state.disk the rows are not kept, and the text says so
        let mem = stale_pins(anchor.number, new.0, &pins, false).to_string();
        assert!(
            mem.contains("--state.disk is off") && !mem.contains("resumes from"),
            "{mem}"
        );
        // a pin of the right number and another hash does not cover it
        std::fs::write(&file, line((new.0, B256::repeat_byte(7)))).unwrap();
        assert_eq!(
            check(&reread_pins(&cfg, &pins)),
            Err(AnchorError::NotPinned)
        );
        // the operator refreshes the file and starts again: the pivot passes the pin check (the
        // proof itself is not in this anchor, so the next refusal is another one)
        std::fs::write(&file, line(new)).unwrap();
        let fresh = reread_pins(&cfg, &pins);
        assert!(fresh.contains(&new));
        assert_eq!(check(&fresh), Err(AnchorError::EmptyProof));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_dialled_peers_vote_and_a_network_group_votes_once() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let peer = |i: u8, ip: [u8; 4], inbound: bool| PeerSnapshot {
            id: PeerId::from([i; 64]),
            name: String::new(),
            caps: Vec::new(),
            eth_version: 68,
            snap_version: 1,
            remote: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), 30303)),
            inbound,
            trusted: false,
            r#static: false,
            asn: None,
        };
        let fake = B256::repeat_byte(9);
        let ans = |ids: &[u8]| -> Vec<(PeerId, B256)> {
            ids.iter().map(|i| (PeerId::from([*i; 64]), fake)).collect()
        };
        // two sybil ids on one /24: one vote, not enough
        let peers = [peer(1, [8, 8, 8, 1], false), peer(2, [8, 8, 8, 2], false)];
        let v = votes_of(&peers, ans(&[1, 2]));
        assert_eq!(v.len(), 1);
        assert!(tally(900, fake, &v).is_err());
        // inbound strangers do not vote at all
        let peers = [peer(1, [8, 8, 8, 1], true), peer(2, [9, 9, 9, 2], true)];
        assert!(votes_of(&peers, ans(&[1, 2])).is_empty());
        // two dialled peers on two networks vote; private addresses are their own group
        let peers = [peer(1, [8, 8, 8, 1], false), peer(2, [9, 9, 9, 2], false)];
        assert!(tally(900, fake, &votes_of(&peers, ans(&[1, 2]))).is_ok());
        let peers = [peer(1, [10, 0, 0, 1], false), peer(2, [10, 0, 0, 2], false)];
        assert!(tally(900, fake, &votes_of(&peers, ans(&[1, 2]))).is_ok());
        // two attacker ids answer first in two groups that also hold 5 honest dialled peers
        // serving the real hash: each group votes on both sides, so the fake hash is refused
        let real = B256::repeat_byte(1);
        let peers: Vec<_> = (1..=7)
            .map(|i| peer(i, [8 + i % 2, 8, 8, i], false))
            .collect();
        let mut a = ans(&[1, 2]);
        a.extend((3..=7).map(|i| (PeerId::from([i; 64]), real)));
        let v = votes_of(&peers, a);
        assert_eq!(v.len(), 4);
        assert!(tally(900, fake, &v).is_err());
        assert!(tally(900, real, &v).is_err(), "2 against 2 is a dispute");
        // trusted or static peers each vote, even in one public /24
        let mut peers = [peer(1, [8, 8, 8, 1], true), peer(2, [8, 8, 8, 2], false)];
        peers[0].trusted = true;
        peers[1].r#static = true;
        assert_eq!(votes_of(&peers, ans(&[1, 2])).len(), 2);
    }

    #[test]
    fn the_pin_is_the_majority_of_at_least_two() {
        let (a, b) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let v = |x: &[(&str, B256)]| -> Vec<(String, B256)> {
            x.iter().map(|(p, h)| ((*p).to_owned(), *h)).collect()
        };
        assert_eq!(
            tally(900, a, &v(&[("p1", a), ("p2", a), ("p3", b)])).unwrap(),
            ["p1", "p2"]
        );
        // a lone witness is not enough, and a tie is a dispute
        assert!(matches!(
            tally(900, a, &v(&[("p1", a), ("p2", b)])),
            Err(SnapSyncError::Witnesses { have: 1, .. })
        ));
        assert!(matches!(
            tally(900, a, &v(&[("p1", a), ("p2", a), ("p3", b), ("p4", b)])),
            Err(SnapSyncError::Disputed { .. })
        ));
        // the peers that serve another hash win: our hash is the minority chain
        assert!(tally(900, a, &v(&[("p1", a), ("p2", b), ("p3", b)])).is_err());
    }

    /// An `Unavailable` download takes a fresh pivot and continues over the same store; any other error
    /// stops it, and the moves are bounded.
    #[test]
    fn a_pivot_chain_through_the_wrong_required_hash_is_refused() {
        let h = |n: u64, salt: u8| Header {
            number: n,
            extra_data: vec![salt].into(),
            ..Header::default()
        };
        let run: BTreeMap<u64, Header> = (10..=20).map(|n| (n, h(n, 1))).collect();
        let none = |_| -> R<Served> { panic!("held in the run") };
        // in the run: the right hash passes, another is a typed error
        assert!(check_required_run(&[(15, h(15, 1).hash())], 20, &run, none).is_ok());
        let e = check_required_run(&[(15, h(15, 2).hash())], 20, &run, none).unwrap_err();
        assert!(
            matches!(&e, SnapSyncError::RequiredBlock(m) if (m.number, m.got) == (15, h(15, 1).hash())),
            "{e}"
        );
        // below the run: asked of the source
        let asked = |n: u64| -> R<Served> { Ok(Served::Hash(h(n, 1).hash())) };
        assert!(check_required_run(&[(5, h(5, 1).hash())], 20, &run, asked).is_ok());
        let e = check_required_run(&[(5, h(5, 2).hash())], 20, &run, asked).unwrap_err();
        assert!(matches!(e, SnapSyncError::RequiredBlock(_)), "{e}");
        // above the head: not applicable
        assert!(check_required_run(&[(99, B256::ZERO)], 20, &run, none).is_ok());
    }

    /// A header run `10..=20` for the required-block tests below.
    fn required_run() -> BTreeMap<u64, Header> {
        (10..=20)
            .map(|n| {
                let h = Header {
                    number: n,
                    extra_data: vec![1u8].into(),
                    ..Header::default()
                };
                (n, h)
            })
            .collect()
    }

    /// Below the downloaded headers and served by no peer (Apothem 83665617 against snap-synced
    /// peers), with a second peer that confirms the source's chain: the check is skipped and the
    /// sync goes on. The skip does not end the check of the other required heights, and a height
    /// above the head is still not applicable.
    #[test]
    fn a_required_block_below_the_window_that_no_peer_serves_is_skipped() {
        let run = required_run();
        let gone = |_| -> R<Served> { Ok(Served::Unserved { agree: 1 }) };
        assert!(check_required_run(&[(5, B256::ZERO)], 20, &run, gone).is_ok());
        // the heights after it are still checked: in the run, a wrong hash is refused
        let right = run[&15].hash();
        let wrong = B256::repeat_byte(9);
        assert!(check_required_run(&[(5, B256::ZERO), (15, right)], 20, &run, gone).is_ok());
        let e = check_required_run(&[(5, B256::ZERO), (15, wrong)], 20, &run, gone).unwrap_err();
        assert!(
            matches!(&e, SnapSyncError::RequiredBlock(m) if (m.number, m.got) == (15, right)),
            "{e}"
        );
        // a source error is not a skip
        let broken = |_| -> R<Served> { Err(SnapSyncError::Stopped) };
        let e = check_required_run(&[(5, B256::ZERO)], 20, &run, broken).unwrap_err();
        assert!(matches!(e, SnapSyncError::Stopped), "{e}");
    }

    /// Below the downloaded headers and served by no peer, with no second peer on the source's
    /// chain: nothing but the source vouches for its chain, so the height is not skipped. It is a
    /// peer fault, retried with another source and ended by the wait, never a fatal error.
    #[test]
    fn a_required_block_below_the_window_without_a_second_peer_is_retried() {
        let run = required_run();
        let alone = |_| -> R<Served> { Ok(Served::Unserved { agree: 0 }) };
        let e = check_required_run(&[(5, B256::ZERO)], 20, &run, alone).unwrap_err();
        assert!(
            matches!(e, SnapSyncError::RequiredMissing { number: 5, .. }),
            "{e}"
        );
        assert!(is_peer_fault(&e));
        let mut tries = 0u32;
        let e = retry_on_peer_fault(
            &mut (),
            Duration::from_millis(30),
            |_| -> R<()> {
                tries += 1;
                check_required_run(&[(5, B256::ZERO)], 20, &run, alone)
            },
            |_, _| {},
            |_| {
                std::thread::sleep(Duration::from_millis(10));
                Ok(())
            },
        )
        .unwrap_err();
        assert!(
            matches!(e, SnapSyncError::RequiredMissing { number: 5, .. }) && tries > 1,
            "{e} {tries}"
        );
        // a second peer joins: the next try goes on
        let joined = |_| -> R<Served> { Ok(Served::Unserved { agree: 1 }) };
        assert!(check_required_run(&[(5, B256::ZERO)], 20, &run, joined).is_ok());
    }

    /// The peers that confirm the source's chain are those whose header at the run's low end is
    /// the source's: a peer without it, or on another chain, does not count. The count is by
    /// distinct node id, not by connection or by the short log id.
    #[test]
    fn only_peers_with_the_sources_header_at_the_low_end_confirm_its_chain() {
        let ours = B256::repeat_byte(1);
        let other = B256::repeat_byte(2);
        let src = PeerId::repeat_byte(9);
        let a = |b: u8, lo: Option<B256>| (PeerId::repeat_byte(b), lo, None);
        assert_eq!(agreeing(ours, src, &[]), 0);
        assert_eq!(
            agreeing(ours, src, &[a(1, None), a(2, Some(other))]),
            0,
            "no answer, or another chain"
        );
        assert_eq!(
            agreeing(
                ours,
                src,
                &[a(1, Some(ours)), a(2, Some(other)), a(3, Some(ours))]
            ),
            2
        );
        // the source's own node id never counts, even if it appears again among the answers
        assert_eq!(
            agreeing(ours, src, &[a(9, Some(ours)), a(1, Some(ours))]),
            1
        );
    }

    /// One other node that reconnects (the same node id, several entries) is one confirmer, not
    /// several. The source that reconnects (its own id under several entries) is no confirmer: with
    /// nothing else, a required height below the window that no peer serves is `RequiredMissing`.
    #[test]
    fn a_reconnecting_peer_is_one_confirmer_and_does_not_alone_confirm() {
        let ours = B256::repeat_byte(1);
        let src = PeerId::repeat_byte(1);
        let same = PeerId::repeat_byte(2);
        // three connection entries of one node id, as a log can show after reconnects
        let answers = [
            (same, Some(ours), None),
            (same, Some(ours), None),
            (same, Some(ours), None),
        ];
        assert_eq!(agreeing(ours, src, &answers), 1);
        // a stale entry that still carries the source's own id is ignored
        let with_source = [
            (src, Some(ours), None),
            (same, Some(ours), None),
            (same, Some(ours), None),
        ];
        assert_eq!(agreeing(ours, src, &with_source), 1);
        let run = required_run();
        let only_source = [(src, Some(ours), None), (src, Some(ours), None)];
        assert_eq!(agreeing(ours, src, &only_source), 0);
        let alone = |_| -> R<Served> {
            Ok(Served::Unserved {
                agree: agreeing(ours, src, &only_source),
            })
        };
        let e = check_required_run(&[(5, B256::ZERO)], 20, &run, alone).unwrap_err();
        assert!(
            matches!(e, SnapSyncError::RequiredMissing { number: 5, .. }),
            "{e}"
        );
    }

    /// Two distinct node ids that both carry the source's header at the low end are two
    /// confirmers. A required height below the window that no peer serves is then skipped.
    #[test]
    fn two_distinct_node_ids_confirm_the_sources_chain() {
        let ours = B256::repeat_byte(1);
        let src = PeerId::repeat_byte(1);
        let a = PeerId::repeat_byte(2);
        let b = PeerId::repeat_byte(3);
        let answers = [(a, Some(ours), None), (b, Some(ours), None)];
        assert_eq!(agreeing(ours, src, &answers), 2);
        // the same short log prefix on two node ids still counts as two (`short` is four bytes)
        let almost = {
            let mut x = [2u8; 64];
            x[5] = 1;
            PeerId::from(x)
        };
        assert_eq!(&short(&a)[..], &short(&almost)[..]);
        assert_ne!(a, almost);
        assert_eq!(
            agreeing(
                ours,
                src,
                &[(a, Some(ours), None), (almost, Some(ours), None)]
            ),
            2
        );
        let run = required_run();
        let two = |_| -> R<Served> {
            Ok(Served::Unserved {
                agree: agreeing(ours, src, &answers),
            })
        };
        assert!(check_required_run(&[(5, B256::ZERO)], 20, &run, two).is_ok());
    }

    /// Below the downloaded headers, a hash that a peer serves and that is not the required one is
    /// fatal: not a warning, and not a peer fault that is retried.
    #[test]
    fn a_wrong_required_hash_below_the_window_is_fatal() {
        let run = required_run();
        let want = B256::repeat_byte(7);
        let wrong = B256::repeat_byte(8);
        let serves_wrong = |_| -> R<Served> { Ok(Served::Hash(wrong)) };
        let e = check_required_run(&[(5, want)], 20, &run, serves_wrong).unwrap_err();
        assert!(
            matches!(&e, SnapSyncError::RequiredBlock(m) if (m.number, m.want, m.got) == (5, want, wrong)),
            "{e}"
        );
        assert!(!is_peer_fault(&e));
        // the right hash passes
        let serves_right = |_| -> R<Served> { Ok(Served::Hash(want)) };
        assert!(check_required_run(&[(5, want)], 20, &run, serves_right).is_ok());
    }

    /// A required height inside the window that the run lacks is a peer fault: retried with another
    /// source, and the retries end with the wait.
    #[test]
    fn a_required_block_missing_inside_the_window_is_a_retried_peer_fault() {
        let mut run = required_run();
        let gone = |_| -> R<Served> { Ok(Served::Unserved { agree: 3 }) };
        run.remove(&15);
        let e = check_required_run(&[(15, B256::ZERO)], 20, &run, gone).unwrap_err();
        assert!(
            matches!(e, SnapSyncError::RequiredMissing { number: 15, .. }),
            "{e}"
        );
        assert!(is_peer_fault(&e));
        // retried until the wait is over, then the last fault is returned
        let mut tries = 0u32;
        let e = retry_on_peer_fault(
            &mut (),
            Duration::from_millis(30),
            |_| -> R<()> {
                tries += 1;
                check_required_run(&[(15, B256::ZERO)], 20, &run, gone)
            },
            |_, _| {},
            |_| {
                std::thread::sleep(Duration::from_millis(10));
                Ok(())
            },
        )
        .unwrap_err();
        assert!(
            matches!(e, SnapSyncError::RequiredMissing { number: 15, .. }) && tries > 1,
            "{e} {tries}"
        );
        // a source that serves the height after all ends the fault
        let right = required_run()[&15].hash();
        let serves = |_| -> R<Served> { Ok(Served::Hash(right)) };
        assert!(check_required_run(&[(15, right)], 20, &run, serves).is_ok());
    }

    /// A header request during the download gets an empty answer with its own id, framed or not.
    #[test]
    fn a_header_request_during_the_download_gets_an_empty_answer() {
        for id in [None, Some(7)] {
            assert_eq!(
                empty_headers(id),
                Eth::BlockHeaders {
                    id,
                    headers: Vec::new()
                }
            );
        }
    }

    /// A source without a required block (a snap-synced geth) is answered by another peer, but only
    /// by one whose header at the run's low end is ours.
    #[test]
    fn a_required_block_the_source_lacks_comes_from_a_peer_on_our_chain() {
        let ours = B256::repeat_byte(1);
        let other = B256::repeat_byte(2);
        let want = B256::repeat_byte(7);
        let wrong = B256::repeat_byte(8);
        let a = |b: u8, lo: Option<B256>, n: Option<B256>| (PeerId::repeat_byte(b), lo, n);
        // no peer answers, or only peers on another chain hold the block: nothing
        assert_eq!(pick_required(ours, &[]), None);
        assert_eq!(pick_required(ours, &[a(0, Some(other), Some(want))]), None);
        // a peer on our chain without the block is skipped; the next one answers
        let r = pick_required(
            ours,
            &[a(1, Some(ours), None), a(2, Some(ours), Some(want))],
        );
        assert_eq!(r, Some((PeerId::repeat_byte(2), want)));
        // a peer on our chain with another hash at the height is the answer (the check refuses it)
        let r = pick_required(ours, &[a(1, Some(ours), Some(wrong))]).unwrap();
        assert!(
            check_required_run(&[(5, want)], 20, &BTreeMap::new(), |_| Ok(Served::Hash(
                r.1
            )))
            .is_err()
        );
    }

    /// the pivot is taken from the best head. A peer at genesis (rank = the genesis
    /// difficulty) and a peer on a chain that stopped at an old V1 height (69.5M of 109.7M) are not
    /// asked while a tip peer is connected; with no better peer they still are the answer, and their
    /// fault is then retried, not fatal. A peer whose pivot failed is not asked again while another
    /// peer is available, and when every peer is cooling down there is none.
    #[test]
    fn the_pivot_source_is_the_best_head_not_the_first_peer() {
        let id = PeerId::repeat_byte;
        let tip = 109_700_000u64;
        // head 0 first (lowest id), then the tip peer
        let peers = [(id(1), 1u64, false), (id(2), tip, false)];
        assert_eq!(pivot_pick(peers.into_iter()), Some(id(2)));
        // a stale V1-height peer
        let peers = [
            (id(1), 69_558_564, false),
            (id(2), tip, false),
            (id(3), 69_561_832, false),
        ];
        assert_eq!(pivot_pick(peers.into_iter()), Some(id(2)));
        // the best head first among the near-best
        let peers = [(id(1), tip - 500, false), (id(2), tip, false)];
        assert_eq!(pivot_pick(peers.into_iter()), Some(id(2)));
        // a cooling peer is skipped for a near-best one, then for a far-behind one
        let peers = [
            (id(1), tip, true),
            (id(2), tip - 500, false),
            (id(3), 1, false),
        ];
        assert_eq!(pivot_pick(peers.into_iter()), Some(id(2)));
        let peers = [
            (id(1), tip, true),
            (id(2), tip - 500, true),
            (id(3), 1, false),
        ];
        assert_eq!(pivot_pick(peers.into_iter()), Some(id(3)));
        // only a stale peer: it is the source (its answer is then a retried fault)
        assert_eq!(pivot_pick([(id(1), 1u64, false)].into_iter()), Some(id(1)));
        // every peer cooling, or none: nothing to ask, the caller waits
        assert_eq!(pivot_pick([(id(1), tip, true)].into_iter()), None);
        assert_eq!(pivot_pick(std::iter::empty()), None);
    }

    /// head 0, a V1-height head and an empty header answer are faults of the peer asked; the
    /// pivot is tried again and takes the usable peer when it connects. The sync ends only when the
    /// wait is over, with the last fault.
    #[test]
    fn a_peer_fault_is_retried_until_a_usable_peer_is_there() {
        let at_genesis = || SnapSyncError::NoPivot {
            from: 0,
            last: "the chain is shorter than the pivot depth".into(),
        };
        let stale_v1 = || SnapSyncError::V1(69_558_564);
        let empty_answer = || bad(&PeerId::repeat_byte(8), "no headers from 109700550");
        for first in [at_genesis(), stale_v1(), empty_answer()] {
            let name = first.to_string();
            let mut first = Some(first);
            // the usable peer connects after two faults
            let (mut tries, mut charged, mut pauses) = (0u32, 0u32, 0u32);
            let r = retry_on_peer_fault(
                &mut (),
                Duration::from_secs(60),
                |_| {
                    tries += 1;
                    match (tries, first.take()) {
                        (1, Some(e)) => Err(e),
                        (2, _) => Err(SnapSyncError::NoSnap(Duration::ZERO)),
                        _ => Ok(tries),
                    }
                },
                |_, _| charged += 1,
                |_| {
                    pauses += 1;
                    Ok(())
                },
            );
            assert_eq!(r.unwrap(), 3, "{name}");
            assert_eq!((charged, pauses), (2, 2), "{name}");
        }
        // an empty answer from a peer: it cools down and is not chosen twice in a row while another
        // peer is available, whatever the order of ids and ranks
        let id = PeerId::repeat_byte;
        // state: (cooling peers, the peer asked last)
        let mut st: (std::collections::HashSet<PeerId>, Option<PeerId>) = Default::default();
        let mut asked = vec![];
        let r = retry_on_peer_fault(
            &mut st,
            Duration::from_secs(60),
            |st| {
                let peers = [id(1), id(2), id(3)].map(|p| (p, 100u64, st.0.contains(&p)));
                let src = pivot_pick(peers.into_iter()).unwrap();
                asked.push(src);
                st.1 = Some(src);
                if src == id(3) {
                    Ok(src)
                } else {
                    Err(bad(&src, "no headers from 109700550"))
                }
            },
            |st, _| {
                if let Some(p) = st.1 {
                    st.0.insert(p);
                }
            },
            |_| Ok(()),
        );
        assert_eq!((r.unwrap(), asked), (id(3), vec![id(1), id(2), id(3)]));
        // nothing usable for the whole wait: the last fault is returned, after at least one retry
        let mut tries = 0u32;
        let e = retry_on_peer_fault(
            &mut (),
            Duration::from_millis(30),
            |_| -> R<()> {
                tries += 1;
                Err(SnapSyncError::V1(1))
            },
            |_, _| {},
            |_| {
                std::thread::sleep(Duration::from_millis(10));
                Ok(())
            },
        )
        .unwrap_err();
        assert!(
            matches!(e, SnapSyncError::V1(1)) && tries > 1,
            "{e} {tries}"
        );
        // anything else is not retried
        let mut tries = 0u32;
        let e = retry_on_peer_fault(
            &mut (),
            Duration::from_secs(60),
            |_| -> R<()> {
                tries += 1;
                Err(SnapSyncError::Stopped)
            },
            |_, _| {},
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(e, SnapSyncError::Stopped) && tries == 1);
    }

    /// Peers connected, but none gives a usable pivot (a snap/1 peer whose pivot failed): the
    /// waiting line names the same three fixes as the line of a sync with no peer at all.
    #[test]
    fn a_failed_pivot_with_peers_connected_names_the_fixes() {
        let mut lines = vec![];
        let mut tries = 0u32;
        let r = retry_on_peer_fault_saying(
            &mut (),
            Duration::from_secs(60),
            |_| {
                tries += 1;
                match tries {
                    1 => Err(bad(&PeerId::repeat_byte(9), "no headers from 109700550")),
                    2 => Err(SnapSyncError::NoPivot {
                        from: 0,
                        last: "the chain is shorter than the pivot depth".into(),
                    }),
                    _ => Ok(tries),
                }
            },
            |_, _| {},
            |_| Ok(()),
            |l| lines.push(l.to_owned()),
        );
        assert_eq!(r.unwrap(), 3);
        assert_eq!(lines.len(), 2, "{lines:?}");
        let fixes = no_server_hint(51, 0, PEER_WAIT, &SnapSyncError::NoPeers(PEER_WAIT));
        for l in &lines {
            assert!(l.starts_with("no usable peer for a pivot ("), "{l}");
            assert!(l.contains("gives up in "), "{l}");
            for fix in [
                "(1) test the snap server you named with `xone p2p check <enode>`",
                "(2) name a reachable snap server with --bootnodes",
                "(3) stop and start with --syncmode full on a new datadir",
            ] {
                assert!(l.contains(fix), "{l}");
                assert!(fixes.contains(fix), "{fixes}");
            }
        }
    }

    /// a missing snap/1 peer is waited out for as long as it takes, with a hint after each
    /// wait; a stop or any other error ends the wait at once.
    #[test]
    fn the_first_snap_peer_is_waited_for_without_end() {
        let mut tries = 0u32;
        let mut hints = vec![];
        let r = until_snap_peer(
            &mut (),
            |_| {
                tries += 1;
                match tries {
                    // far more failed waits than PIVOT_WAIT / PEER_WAIT (7)
                    1..=40 if tries.is_multiple_of(2) => Err(SnapSyncError::NoPeers(PEER_WAIT)),
                    1..=40 => Err(SnapSyncError::NoSnap(PEER_WAIT)),
                    _ => Ok(tries),
                }
            },
            |_, e| hints.push(e.to_string()),
        );
        assert_eq!(r.unwrap(), 41);
        assert_eq!(hints.len(), 40);
        for (stop, name) in [
            (SnapSyncError::Stopped, "stopped"),
            (SnapSyncError::Io("the net service stopped".into()), "io"),
        ] {
            let mut stop = Some(stop);
            let mut hinted = 0;
            let e = until_snap_peer(
                &mut (),
                |_| -> R<()> { Err(stop.take().unwrap()) },
                |_, _| hinted += 1,
            )
            .unwrap_err();
            assert_eq!(hinted, 0, "{name}");
            assert!(!matches!(e, SnapSyncError::NoSnap(_)), "{name}");
        }
        let h = no_server_hint(
            50,
            3,
            Duration::from_secs(960),
            &SnapSyncError::NoSnap(PEER_WAIT),
        );
        assert!(
            h.starts_with("no snap/1 server after 960 s (3 peer(s) connected"),
            "{h}"
        );
        assert!(
            h.contains("--bootnodes") && h.contains("still waiting"),
            "{h}"
        );
        // the RPC answers sync status meanwhile, and the line says what to do
        assert!(
            h.contains("HTTP RPC answers only eth_syncing") && !h.contains("stays closed until"),
            "{h}"
        );
        // all served methods, from the stub's own table
        assert!(
            h.contains("net_peerCount, net_listening and web3_clientVersion"),
            "{h}"
        );
        assert!(
            h.contains("xone p2p check <enode>") && h.contains("--syncmode full"),
            "{h}"
        );
        // the hint names the network the node runs: Apothem is not "XDC mainnet"
        for (chain_id, name) in [
            (50, "XDC mainnet"),
            (51, "Apothem"),
            (11155111, "this network"),
        ] {
            let h = no_server_hint(
                chain_id,
                0,
                Duration::from_secs(120),
                &SnapSyncError::NoPeers(PEER_WAIT),
            );
            assert!(
                h.contains(&format!("Public discovery on {name} rarely")),
                "{h}"
            );
            assert!(h.contains("(no peer connected)"), "{h}");
            if chain_id != 50 {
                assert!(!h.contains("XDC mainnet"), "{h}");
            }
        }
    }

    /// the peer a pivot fault names is the one that cools down; a fault that names no
    /// connected peer leaves the choice to the caller (the pivot source).
    #[test]
    fn a_pivot_fault_blames_the_peer_it_names() {
        let (window, pivot) = (PeerId::repeat_byte(0x60), PeerId::repeat_byte(0xd1));
        let known = [pivot, window];
        let e = bad(&window, "no bodies or receipts for the window");
        assert_eq!(blamed(known.iter(), &e), Some(window));
        let gone = bad(&PeerId::repeat_byte(7), "gone");
        assert_eq!(blamed(known.iter(), &gone), None);
        assert_eq!(
            blamed(known.iter(), &SnapSyncError::NoSnap(Duration::ZERO)),
            None
        );
    }

    #[test]
    fn a_repivot_waits_for_a_new_root() {
        let root = |n: u8| B256::repeat_byte(n);
        // the source names root 1 three times, then root 2
        let mut calls = 0u8;
        let mut last = None;
        let mut f = |c: &mut u8| -> R<((), B256)> {
            *c += 1;
            Ok(((), root(if *c <= 3 { 1 } else { 2 })))
        };
        assert_eq!(
            fresh_root(&mut calls, &mut last, 10, Duration::ZERO, &mut f)
                .unwrap()
                .1,
            root(1)
        );
        assert_eq!(
            fresh_root(&mut calls, &mut last, 10, Duration::ZERO, &mut f)
                .unwrap()
                .1,
            root(2)
        );
        assert_eq!(calls, 4);
        // out of tries: the same root is given back (the move budget then ends the sync)
        let mut last = Some(root(5));
        let mut n = 0u8;
        let r = fresh_root(&mut n, &mut last, 3, Duration::ZERO, |n: &mut u8| {
            *n += 1;
            Ok(((), root(5)))
        });
        assert_eq!((r.unwrap().1, n), (root(5), 3));
        // XDC (one try): never waits
        let mut n = 0u8;
        let _ = fresh_root(&mut n, &mut last, 1, Duration::ZERO, |n: &mut u8| {
            *n += 1;
            Ok(((), root(5)))
        });
        assert_eq!(n, 1);
    }

    #[test]
    fn unavailable_moves_the_pivot_and_keeps_the_store() {
        let root = |n: u8| B256::repeat_byte(n);
        let mut asked = vec![];
        let (p, st) = repivot(
            &mut 0u8,
            |n| {
                *n += 1;
                Ok((*n, root(*n)))
            },
            |st, _| {
                asked.push(st.progress.root);
                if st.progress.root == root(3) {
                    return Ok(());
                }
                // the data of this run stays through the move
                st.accounts.insert(st.progress.root, Account::default());
                Err(SyncError::Unavailable)
            },
        )
        .unwrap();
        assert_eq!((p, st.progress.root), (3, root(3)));
        assert_eq!(asked, [root(1), root(2), root(3)]);
        assert_eq!(st.accounts.len(), 2);
        assert!(st.progress.stale);

        let e = repivot(
            &mut (),
            |_| Ok(((), root(1))),
            |_, _| Err(SyncError::Unavailable),
        );
        assert!(matches!(
            e,
            Err(SnapSyncError::State(SyncError::Unavailable))
        ));
        // a download that keeps gaining rows is not cut off at MAX_REPIVOTS moves
        let mut k = 0u8;
        let (_, st) = repivot(
            &mut (),
            |_| Ok(((), root(1))),
            |st, _| {
                k += 1;
                if u32::from(k) > 2 * MAX_REPIVOTS {
                    return Ok(());
                }
                st.accounts.insert(root(k), Account::default());
                Err(SyncError::Unavailable)
            },
        )
        .unwrap();
        assert_eq!(st.accounts.len(), 2 * MAX_REPIVOTS as usize);
        let mut n = 0;
        let e = repivot(
            &mut (),
            |_| Ok(((), root(1))),
            |_, _| {
                n += 1;
                Err(SyncError::Peer(xone_snap::client::PeerError::Timeout))
            },
        );
        // a peer failure takes a fresh pivot and source, up to MAX_PEER_FAILURES in a row
        assert!(e.is_err() && n == MAX_PEER_FAILURES + 1, "{n}");
        let mut n = 0;
        let (_, st) = repivot(
            &mut (),
            |_| Ok(((), root(1))),
            |st, _| {
                n += 1;
                if n == 3 {
                    return Ok(());
                }
                st.accounts.insert(root(n), Account::default());
                Err(SyncError::Peer(xone_snap::client::PeerError::Disconnected))
            },
        )
        .unwrap();
        assert_eq!(
            (n, st.accounts.len()),
            (3, 2),
            "the rows of the failed runs stay"
        );
    }
}
