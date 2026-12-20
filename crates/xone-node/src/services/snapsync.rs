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
use alloy_primitives::{b256, keccak256, Address, Bytes, B256, U256};
use alloy_rlp::Decodable;
use tokio::{runtime::Handle, sync::mpsc::Receiver, time::timeout};
use xone_chainspec::{ChainSpec, Genesis};
use xone_consensus::{
    chain::signed_hash,
    v1::checkpoint::addresses,
    v2::{epoch_switch, gap_snapshot},
    verify::{Body, BodyVerifier, Receipt},
};
use xone_executor::{max_code_len, try_apply_bal_block, BalRefuse, LiveState};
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
};
use xone_state::{system_contracts::validator_0x88, Account, StateRead};
use xone_sync::{
    bootstrap::{
        header_pool,
        manifest::{build_anchor, parse_pins, Side, SignRow},
        minimal::SNAP_SERVE_DEPTH,
        plan_at, verify_anchor, walk_pins, Anchor, AnchorError, Class, Context, PinSource, PinWalk,
        Walked,
    },
    store::{Block, Install, Record, StateRows, Store},
};

use super::{
    chain::to_body,
    core::{now, RETENTION},
    from_wire,
    net::{node_key, NetService},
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
    /// on mainnet the pin must name the pivot's switch; a walk from an older one is not offered.
    #[error("--snap.pin-chain is not allowed on XDC mainnet: pin the most recent epoch-switch block in --snap.pins")]
    PinChainMainnet,
    /// QNet certifies its blocks with hybrid QCs from `pqConsensusBlock`, which the anchor check
    /// cannot verify yet.
    #[error("--syncmode snap is refused on QNet (chain 5051): snap cannot anchor on hybrid QCs yet. Use --syncmode full (the default there)")]
    HybridAnchor,
    /// `--snap.builtin-root` on a release that carries no root for the chain.
    #[error("--snap.builtin-root: this release carries no built-in epoch-switch root for chain {0}; pass --snap.pins <file>")]
    NoBuiltinRoot(u64),
    #[error("no peer after {0:?}")]
    NoPeers(Duration),
    #[error("no peer serves snap/1 after {0:?}: snap sync needs one, refusing (not falling back to full sync)")]
    NoSnap(Duration),
    /// the full id, so a fault cools the peer it names after it drops too; the message
    /// shows the short form
    #[error("peer {}: {why}", short(.peer))]
    Peer { peer: PeerId, why: String },
    #[error("no pivot within {PIVOT_SEARCH} blocks below {from} has a verified anchor: {last}")]
    NoPivot { from: u64, last: String },
    #[error("anchor of block {0}: {1}")]
    Anchor(u64, AnchorError),
    /// The pivot is past the newest pinned epoch and the pins file was not refreshed: the sync stops
    /// instead of going on unverified. The text tells the operator what to do. `past_pins`: the
    /// pivot's epoch-switch block is above every pin, so the same file stops again on a restart
    /// ([`STALE_PINS_EXIT_CODE`]); otherwise (a pin of the same number with another hash) another
    /// start may pass, and the exit status is 1. A pivot from a peer behind the newest pin is
    /// [`Self::BehindPins`], not this.
    #[error("{text}")]
    PinsStale { text: String, past_pins: bool },
    /// The pivot's epoch-switch block is below the newest pin and no pin has its number: the source
    /// peer is behind the pins file. A fault of that peer: it cools down and another is asked.
    #[error("the pivot {pivot} has its epoch-switch block {switch} below the newest pin {newest}: the source peer is behind the --snap.pins file")]
    BehindPins {
        pivot: u64,
        switch: u64,
        newest: u64,
    },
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
    /// lacks it, or it lies below them, no peer serves it, no built-in checkpoint above it is on
    /// the source's chain, and no second peer confirms the source's chain. The source cools down,
    /// another is tried, and the retries end with the pivot wait ([`PIVOT_WAIT`]). See
    /// [`check_required_run_with`].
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
    /// No configured source can give the state of a gap block: every `--snap.gap-rpc` node is
    /// unusable and no snap/1 peer is configured (the start-time probe). The operator fixes the
    /// configuration; a supervisor can stop restarting on [`NO_SOURCE_EXIT_CODE`].
    #[error("no usable snap source: {0}")]
    NoUsableSource(String),
    /// The pivot wait ended after peers failed it (lagging, behind the pins, without the pivot
    /// state) and none gave a usable pivot. Temporary: a supervisor retries on
    /// [`NO_PEER_EXIT_CODE`].
    #[error("no usable snap peer yet: {0}")]
    NoPivotPeer(String),
    /// `--snap.fallback-full-after`: that many waits in a row ended without a usable snap/1 pivot
    /// while no state was downloaded on this datadir; the start goes on in full sync
    /// ([`super::snapfallback`]). A caller that cannot switch exits with [`NO_PEER_EXIT_CODE`].
    #[error("snap sync gives way to full sync: {0}")]
    FallbackFull(String),
    /// A peer that cannot serve the state at the pivot root (the walk back of a gap block failed).
    /// It stays out of the pivot choice for [`NO_STATE_COOLDOWN`], across re-pivots.
    #[error("peer {}: {why}", short(.peer))]
    PivotState { peer: PeerId, why: String },
    #[error("state: {0}")]
    State(#[from] SyncError),
    #[error("the account with key {0} holds more than 2^256 and no xOne peer (xpre/1) told its address; the executor needs the address of such an account, so this sync cannot continue")]
    WideAddress(B256),
    #[error("state root {got} rebuilt from the hashed rows, the pivot header says {want}")]
    Root { got: B256, want: B256 },
    #[error("{0}")]
    Io(String),
}

/// The exit status of a snap sync that has no usable configured state source (see
/// [`SnapSyncError::NoUsableSource`]). Codes 3 to 6 belong to [`xone_node::NodeError`] and the halt.
pub const NO_SOURCE_EXIT_CODE: u8 = 7;

/// The exit status of a snap sync whose pivot's epoch-switch block is above every pin of the pins
/// file: a restart with the same file stops again.
pub const STALE_PINS_EXIT_CODE: u8 = 8;

/// The exit status of a pivot wait that gave up after peers failed it
/// ([`SnapSyncError::NoPivotPeer`]): no usable snap peer yet, retry. Must not be in a unit's
/// `RestartPreventExitStatus`.
pub const NO_PEER_EXIT_CODE: u8 = 9;

/// The line after an exit with [`NO_PEER_EXIT_CODE`]: a service manager restarts the node into the
/// same wait, which on a network with no reachable snap/1 server never ends by itself.
pub const NO_PEER_ADVICE: &str = "exit 9: no usable snap/1 peer yet; a service manager that \
    restarts the node starts the same wait again. If no snap/1 server is reachable, start with \
    --syncmode full (it needs no snap server and executes from genesis), or pass \
    --snap.fallback-full-after <n> to go on in full sync by itself after n such waits while no \
    state was downloaded";

impl SnapSyncError {
    /// 0 for a stop the operator asked for (SIGTERM, SIGINT): the datadir is still empty.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Stopped => 0,
            Self::NoUsableSource(_) => NO_SOURCE_EXIT_CODE,
            Self::NoPivotPeer(_) | Self::FallbackFull(_) => NO_PEER_EXIT_CODE,
            Self::PinsStale {
                past_pins: true, ..
            } => STALE_PINS_EXIT_CODE,
            _ => 1,
        }
    }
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
    faults: Faults,
    /// The peer each pivot try asks, and the peers whose pivot failed.
    pivot: PivotCool,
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
    /// epoch switches a `--snap.pin-chain` walk authenticated, each with the epoch switches walked
    /// to it from the operator or built-in pin: a re-pivot walks on from them.
    chained: BTreeMap<(u64, B256), u64>,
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

/// Why [`replay_pool`] failed: the peers answered empty for the pivot root (or hold no 0x88
/// account there), as against any other failure (a timeout, a disconnect, a bad proof).
#[derive(Debug, PartialEq, Eq)]
enum ReplayErr {
    NoState(String),
    Other(String),
}

impl std::fmt::Display for ReplayErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::NoState(s) | Self::Other(s)) = self;
        f.write_str(s)
    }
}

impl From<String> for ReplayErr {
    fn from(s: String) -> Self {
        Self::Other(s)
    }
}

impl From<&str> for ReplayErr {
    fn from(s: &str) -> Self {
        Self::Other(s.into())
    }
}

/// The failure of the 0x88 account read at the pivot root, typed.
fn pivot_account_err(e: SyncError) -> ReplayErr {
    let why = format!("the 0x88 account at the pivot: {e}");
    match e {
        SyncError::Unavailable => ReplayErr::NoState(why),
        _ => ReplayErr::Other(why),
    }
}

/// The fault of a failed walk back: [`SnapSyncError::PivotState`] only when the peer is still
/// connected and answered empty; a peer that left, a timeout or a bad proof is a plain fault.
fn walk_failure(known: bool, r: &ReplayErr, peer: &PeerId, why: String) -> SnapSyncError {
    if known && matches!(r, ReplayErr::NoState(_)) {
        SnapSyncError::PivotState { peer: *peer, why }
    } else {
        bad(peer, why)
    }
}

fn bad(peer: &PeerId, why: impl std::fmt::Display) -> SnapSyncError {
    SnapSyncError::Peer {
        peer: *peer,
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
                // once per peer in this run: a peer that redials every few seconds is counted
                // and shown in the waiting lines
                if self.pivot.joined(&peer) {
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
                }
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
                ..
            } => {
                let _ = self.peers.send(&peer, empty_headers(id));
                None
            }
            Event::Message { peer, msg, .. } => Some((peer, msg)),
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
        self.pick_where(xone, |_| true)
    }

    fn pick_where(&self, xone: bool, eligible: impl Fn(&PeerId) -> bool) -> Option<PeerId> {
        self.known
            .keys()
            .filter(|p| eligible(p) && self.has(p, Sub::Snap) && (!xone || self.has(p, Sub::Xpre)))
            .min_by_key(|p| (self.faults.get(p), **p))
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
                    let cooling = self.pivot.cooling(id, now);
                    (*id, p.rank, cooling)
                }),
        )
    }

    /// Takes the events of the net service for `dur`: peers that connect meanwhile become known.
    fn idle(&mut self, dur: Duration) -> R<()> {
        let until = Instant::now() + dur;
        while self.next(until)?.is_some() {}
        Ok(())
    }

    fn fault(&mut self, p: &PeerId) {
        self.faults.fault(p);
    }

    /// `p` did not answer in time: a fault that a fresh pivot does not clear.
    fn timed_out(&mut self, p: &PeerId) {
        self.faults.timed_out(p);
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
        self.timed_out(&peer);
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
            self.timed_out(p);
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
                Sub::Xpre => preimage::Message::decode(c, &body).map(|m| m.id()).ok(),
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
                faults: self.faults.get(id),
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
            self.faults.answered(&from);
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
            let wake = self.sched.next_wake(Instant::now());
            if !self.sched.has_flying() && wake.is_none() {
                // queued and nobody to take it: not a wait that ends
                self.sched.fail_queued(PeerError::Disconnected);
                continue;
            }
            // a peer that refused while busy is asked again when its wait ends
            let until = [self.sched.next_deadline(), wake]
                .into_iter()
                .flatten()
                .min()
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
                self.timed_out(&p);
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
        let t = xone_executor::tx::decode_stored(raw, chain_id, None)
            .map_err(|e| err(e.to_string()))?;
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
    if chain_id == xone_chainspec::QNET_CHAIN_ID {
        return Err(SnapSyncError::HybridAnchor);
    }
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

/// The epoch-switch roots built into the release for XDC mainnet, `(number, hash)`, each read from
/// three public RPCs and recorded in `docs/ops/snap-builtin-root.md`. 80,370,001 is the first V2
/// block, the first epoch switch `PinChain` accepts above the V2 switch block (80,370,000, which it
/// refuses); its parent is the V2 switch block.
const BUILTIN_ROOTS_MAINNET: &[(u64, B256)] = &[(
    80_370_001,
    b256!("5a701a8ba642a9b53475bb19cb9a313829f7afb4287caa76bebaea02f0219f89"),
)];

/// `--snap.builtin-root` applies on XDC mainnet only.
pub(crate) fn builtin_root_on(cfg: &Config, chain_id: u64) -> bool {
    cfg.sync.snap_builtin_root && chain_id == XDC_MAINNET
}

/// Where the pins came from, for the start log and `snap-pivot.txt`.
fn pins_label(cfg: &Config, chain_id: u64, pins: &[(u64, B256)]) -> String {
    if builtin_root_on(cfg, chain_id) && pins == BUILTIN_ROOTS_MAINNET {
        format!(
            "built-in mainnet root {} {} (--snap.builtin-root)",
            pins[0].0, pins[0].1
        )
    } else {
        "operator pins file".to_owned()
    }
}

/// The pins a start uses: the `--snap.pins` file if it has entries, else the built-in root under
/// `--snap.builtin-root`, else what the file gave (`None` without the flag).
pub(crate) fn effective_pins(cfg: &Config, chain_id: u64) -> R<Option<Vec<(u64, B256)>>> {
    effective_pins_from(cfg, chain_id, BUILTIN_ROOTS_MAINNET)
}

fn effective_pins_from(
    cfg: &Config,
    chain_id: u64,
    roots: &[(u64, B256)],
) -> R<Option<Vec<(u64, B256)>>> {
    let file = read_pins(cfg)?;
    if !builtin_root_on(cfg, chain_id) || file.as_ref().is_some_and(|p| !p.is_empty()) {
        return Ok(file);
    }
    if roots.is_empty() {
        return Err(SnapSyncError::NoBuiltinRoot(chain_id));
    }
    Ok(Some(roots.to_vec()))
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
    let begin = switch.saturating_sub(1);
    let end = switch.saturating_add(1);
    let past_pins = pins.iter().all(|p| p.0 < switch);
    let behind = if past_pins {
        ""
    } else {
        "The file has a pin at or above that block, so the pivot peer may be behind the newest pin or on another chain; another start may pick other peers. "
    };
    let text = format!(
        "snap sync stopped: the --snap.pins file does not cover the pivot {pivot} (its epoch-switch block is {switch}; {newest}). {behind}\
Refresh the file: add one line `<number> <0x hash>` for the most recent epoch-switch block, read from a node or explorer you trust \
(docs/ops/snapshot.md, \"Trust: the pins file\"), then start again with the same command. {rows}\n\
On mainnet, if the pins helper is available in your checkout, set RPC1, RPC2, and RPC3 to trusted RPC URLs and run:\n\
python3 ops/tools/xone-snap-pins.py --rpc \"$RPC1\" --rpc \"$RPC2\" --rpc \"$RPC3\" {begin} {end}"
    );
    SnapSyncError::PinsStale { text, past_pins }
}

/// The error for an anchor no pin covers: [`SnapSyncError::BehindPins`] (a fault of the source
/// peer) when the switch is below the newest pin and no pin has its number, else [`stale_pins`]
/// when a pins file is in use (the operator refreshes it), else the plain anchor error.
fn not_pinned(
    pivot: u64,
    switch: u64,
    file_in_use: bool,
    pins: &[(u64, B256)],
    keeps_rows: bool,
) -> SnapSyncError {
    let newest = pins.iter().map(|p| p.0).max().unwrap_or(0);
    if file_in_use && newest > switch && !pins.iter().any(|p| p.0 == switch) {
        SnapSyncError::BehindPins {
            pivot,
            switch,
            newest,
        }
    } else if file_in_use {
        stale_pins(pivot, switch, pins, keeps_rows)
    } else {
        SnapSyncError::Anchor(pivot, AnchorError::NotPinned)
    }
}

/// `--snap.pin-chain` is refused on XDC mainnet, where the pin must name the pivot's switch.
fn pin_chain_policy(chain_id: u64, pin_chain: bool, builtin_root: bool) -> R<()> {
    if pin_chain && chain_id == XDC_MAINNET && !builtin_root {
        return Err(SnapSyncError::PinChainMainnet);
    }
    Ok(())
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
    let key = node_key(cfg).map_err(io)?;
    let mut pc = xone_net::peers::Config::new(
        stamp,
        cfg.network_id.unwrap_or(spec.chain_id),
        spec.genesis_hash,
    );
    cfg.p2p.apply_peer_limits(&mut pc);
    pc.profile_tag = spec.pq_profile_tag();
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
    pc.offer_snap2 |= offer_snap2(cfg, spec);
    if hand_over {
        // as `services::build_with` sets them for the follower
        pc.subnet = spec.xdpos.subnet;
    }
    let (peers, events) = Peers::new(pc.clone(), key);
    peers.set_head_view(g.number, g.timestamp);
    view.set_peers(&peers);
    let mut net = NetService::new(
        cfg,
        rt,
        peers.clone(),
        key,
        &pc,
        spec.ethereum_rules || cfg.p2p.standard_ping,
    )
    .map_err(io)?;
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
        faults: Faults::default(),
        pivot: PivotCool::default(),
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
        chained: BTreeMap::new(),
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
    let pins = effective_pins(cfg, spec.chain_id)?;
    // the rule again on the entries this run uses
    pin_policy(
        spec.chain_id,
        spec.ethereum_rules,
        pins.as_ref().map(Vec::len),
    )?;
    let builtin = builtin_root_on(cfg, spec.chain_id);
    pin_chain_policy(spec.chain_id, cfg.sync.snap_pin_chain, builtin)?;
    let mut pins = pins.unwrap_or_default();
    // the built-in root is walked to each pivot with the --snap.pin-chain checks
    let walking;
    let cfg = if builtin && !cfg.sync.snap_pin_chain {
        let mut c = cfg.clone();
        c.sync.snap_pin_chain = true;
        walking = c;
        &walking
    } else {
        cfg
    };
    if builtin && read_pins(cfg)?.is_none_or(|p| p.is_empty()) {
        eprintln!(
            "snap: --snap.builtin-root: pins are the {} built-in mainnet root(s) {:?}, walked to each pivot",
            pins.len(),
            pins
        );
    }
    eprintln!("snap: --syncmode snap on an empty datadir: state download at a pivot (snap/1)");
    let without_rpc;
    let cfg = if let Some(kept) = gap_rpc_preflight(cfg, spec)? {
        let mut c = cfg.clone();
        c.sync.snap_gap_rpc = kept;
        without_rpc = c;
        &without_rpc
    } else {
        cfg
    };
    // no snap peer yet is not the end either: peers take minutes to find, and on a network
    // whose public peers serve eth only there is none until the operator names one
    let others = if pins.is_empty() { 1 } else { 0 };
    let began = Instant::now();
    until_snap_peer_ending(
        d,
        |d| d.wait_peers(others),
        |d, e| {
            eprintln!(
                "snap: {}{}",
                no_server_hint(spec.chain_id, d.known.len(), began.elapsed(), e),
                d.pivot.rejoins()
            );
            fallback_tick(cfg, e)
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
        // rows may follow: --snap.fallback-full-after no longer switches this datadir
        super::snapfallback::started(&cfg.datadir);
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
            Patience::DISK,
        ) {
            Ok(r) => r,
            Err(e @ SnapSyncError::PinsStale { .. }) => {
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
            "snap: state downloaded in {} s: {}; requests: {} account ranges, {} storage ranges, {} bytecodes, {} trie nodes (heal), {} timed out, {} given to another peer, {} answered with no data, {} refused by a busy peer and asked again; every range proven; state root {got} and the trie rows built in one pass",
            t1.elapsed().as_secs(),
            st.summary(),
            d.n.account_ranges,
            d.n.storage_ranges,
            d.n.byte_codes,
            d.n.trie_nodes,
            d.sched.stats.timeouts,
            d.sched.stats.reassigned,
            d.sched.stats.no_data,
            d.sched.stats.refused,
        );
        let wide = st.wide_accounts().map_err(io)?;
        // the codes are in the store's tables already (`put_codes` of the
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
                let urls = cfg.sync.snap_gap_rpc.as_deref().map(gaprpc::urls)?;
                urls.iter().find_map(|url| {
                    let mut rpc = gaprpc::Rpc::new(url, pivot).ok()?;
                    rpc.preimage(h)
                        .ok()
                        .map(|a| Bytes::copy_from_slice(a.as_slice()))
                })
            })
            .ok_or(SnapSyncError::WideAddress(h))?;
        wide_pre.push((h, p));
    }
    // the size of the pivot state for the BAL catch-up cap; rows already in the tables are not
    // counted (that store does not copy its state to memory, so the catch-up does not run there)
    let state_rows = if rows_in_tables {
        u64::MAX
    } else {
        (rows.accounts.len() + rows.storage.len()) as u64
    };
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
    match apply_bal_catchup(d, cfg, spec, &mut store, &parent_header, &catchup, state_rows) {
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
/// Most peer failures in a row (a disconnect or a timeout of the source) without progress before a
/// memory store gives up; a durable (`--state.disk`) store starts to wait here instead (see
/// [`Patience`]). Each failure takes a fresh pivot and the rows already proven stay (on Hoodi the
/// two snap peers dropped the session once each, and the whole sync stopped at the first drop).
const MAX_PEER_FAILURES: u32 = 8;

/// First wait of a durable download after [`MAX_REPIVOTS`] moves without a row, doubled each time up
/// to [`STALL_WAIT_CAP`].
const STALL_WAIT: Duration = Duration::from_secs(5);
/// Longest single wait of a stalled durable download.
const STALL_WAIT_CAP: Duration = Duration::from_secs(60);
/// Most waiting of a durable download without one new row before it stops (on XDC mainnet
/// the only snap/1 servers answered "no data" for the pivot root for minutes at a time, and a
/// download that had proven 53 million slots stopped after 64 empty moves).
const STALL_LIMIT: Duration = Duration::from_secs(2 * 3600);
/// The per-move log line is printed for the first moves, then at most once in this interval.
const MOVE_LOG_EVERY: Duration = Duration::from_secs(30);
/// Moves logged one by one before [`MOVE_LOG_EVERY`] applies.
const MOVE_LOG_FIRST: u32 = 16;

/// How a download waits out peers that serve no root, or more than [`MAX_PEER_FAILURES`] source-peer
/// failures in a row: a store whose rows are on the device (`--state.disk`) waits and moves again,
/// up to [`STALL_LIMIT`] of waiting without a new row (one budget for both causes); a memory store
/// stops after [`MAX_REPIVOTS`] empty moves or [`MAX_PEER_FAILURES`] peer failures.
#[derive(Clone, Copy)]
struct Patience {
    durable: bool,
    pause: fn(Duration),
    limit: Duration,
}

impl Patience {
    const MEMORY: Self = Self {
        durable: false,
        pause: std::thread::sleep,
        limit: STALL_LIMIT,
    };
    const DISK: Self = Self {
        durable: true,
        pause: std::thread::sleep,
        limit: STALL_LIMIT,
    };
}

/// Downloads the state of a pivot with `run`; on `SyncError::Unavailable` asks `pivot` for a fresh one
/// and runs again over the same store (`StateStore::set_root`), up to [`MAX_REPIVOTS`] times in a row
/// without progress.
fn repivot<C, T>(
    c: &mut C,
    pivot: impl FnMut(&mut C) -> R<(T, B256)>,
    run: impl FnMut(&mut StateStore, &mut C) -> Result<(), SyncError>,
) -> R<(T, StateStore)> {
    repivot_with(
        c,
        pivot,
        |root| Ok(StateStore::new(root)),
        run,
        Patience::MEMORY,
    )
}

/// [`repivot`] over any [`Backend`]: `mk` opens it at the first pivot's root (a store on disk resumes
/// the cursors of an earlier run there). The progress gauge starts at that store
/// (`xone_snap::gauge::fresh`); a move to a new pivot over the same store keeps its counts.
///
/// With `patience.durable` (the rows are on the device), [`MAX_REPIVOTS`] empty moves do not stop the
/// download: it waits ([`STALL_WAIT`], doubled up to [`STALL_WAIT_CAP`]), takes a fresh pivot and goes
/// on with the rows it holds, until `patience.limit` of waiting passes without a new row.
/// The same wait covers more than [`MAX_PEER_FAILURES`] source-peer failures in a row.
fn repivot_with<C, T, B: Backend>(
    c: &mut C,
    mut pivot: impl FnMut(&mut C) -> R<(T, B256)>,
    mk: impl FnOnce(B256) -> R<B>,
    mut run: impl FnMut(&mut B, &mut C) -> Result<(), SyncError>,
    patience: Patience,
) -> R<(T, B)> {
    let mut t = Instant::now();
    let (mut p, root) = pivot(c)?;
    let mut setup = t.elapsed().as_secs_f64();
    let mut st = mk(root)?;
    // a fresh download: `eth_syncing` counts from here; a move below keeps the store and its counts
    xone_snap::gauge::fresh();
    let (mut moves, mut idle, mut kept) = (0, 0, st.summary());
    let (mut peer_fails, mut peer_kept) = (0u32, st.summary());
    // a stalled durable download: the waiting since the last new row, and the next wait
    let (mut waited, mut wait) = (Duration::ZERO, STALL_WAIT);
    let (mut logged, mut quiet) = (None::<Instant>, 0u32);
    loop {
        t = Instant::now();
        match run(&mut st, c) {
            Ok(()) => return Ok((p, st)),
            Err(SyncError::Unavailable) => {
                let now = st.summary();
                if now == kept {
                    idle += 1;
                } else {
                    (idle, waited, wait) = (0, Duration::ZERO, STALL_WAIT);
                }
                kept = now;
                if idle >= MAX_REPIVOTS {
                    if !patience.durable || waited >= patience.limit {
                        return Err(SyncError::Unavailable.into());
                    }
                    eprintln!(
                        "snap: no peer served the pivot root for {idle} moves; the rows stay on disk ({}); waiting {} s and moving again ({} s of at most {} s waited without a new row)",
                        st.summary(),
                        wait.as_secs(),
                        waited.as_secs(),
                        patience.limit.as_secs()
                    );
                    (patience.pause)(wait);
                    waited += wait;
                    wait = (wait * 2).min(STALL_WAIT_CAP);
                    idle = 0;
                }
                moves += 1;
                xone_snap::gauge::moved();
                let down = t.elapsed().as_secs_f64();
                t = Instant::now();
                let (np, root) = xone_snap::gauge::uncounted(|| pivot(c))?;
                let next = t.elapsed().as_secs_f64();
                // one line per move at first, then one per MOVE_LOG_EVERY with the moves between
                if moves <= MOVE_LOG_FIRST || logged.is_none_or(|l| l.elapsed() >= MOVE_LOG_EVERY) {
                    let more = if quiet > 0 {
                        format!(" ({quiet} moves not logged since the last line)")
                    } else {
                        String::new()
                    };
                    eprintln!(
                        "snap: no peer serves root {}: pivot moved to root {root} (move {moves}); kept {}; last pivot: {setup:.1} s to set up, {down:.1} s of download; next: {next:.1} s to set up{more}",
                        st.progress().root,
                        st.summary(),
                    );
                    (logged, quiet) = (Some(Instant::now()), 0);
                } else {
                    quiet += 1;
                }
                setup = next;
                p = np;
                st.set_root(root)
                    .map_err(|e| SnapSyncError::Io(e.to_string()))?;
            }
            Err(SyncError::Peer(e)) => {
                let now = st.summary();
                if now == peer_kept {
                    peer_fails += 1;
                } else {
                    (peer_fails, waited, wait) = (1, Duration::ZERO, STALL_WAIT);
                }
                peer_kept = now;
                if peer_fails > MAX_PEER_FAILURES {
                    // a durable download waits like it does for "no data"
                    if !patience.durable || waited >= patience.limit {
                        return Err(SyncError::Peer(e).into());
                    }
                    eprintln!(
                        "snap: source peer failed ({e}); failure {peer_fails} in a row; the rows stay on disk ({}); waiting {} s ({} s of at most {} s waited without a new row), then a fresh pivot and source",
                        st.summary(),
                        wait.as_secs(),
                        waited.as_secs(),
                        patience.limit.as_secs()
                    );
                    (patience.pause)(wait);
                    waited += wait;
                    wait = (wait * 2).min(STALL_WAIT_CAP);
                } else {
                    eprintln!(
                        "snap: source peer failed ({e}); fresh pivot and source (failure {peer_fails} of {MAX_PEER_FAILURES} in a row); kept {}",
                        st.summary()
                    );
                }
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

/// The total difficulty to install at `pivot`. On a network with a pinned V2-switch TD (XDC
/// mainnet and Apothem) it is geth-XDC's own accumulation, `td(switch) + (pivot - switch)` (every
/// V2 block has difficulty 1), and no peer Status is used. Elsewhere it is [`pivot_td`].
fn installed_td(
    spec: &ChainSpec,
    headers: &BTreeMap<u64, Header>,
    statuses: impl IntoIterator<Item = (B256, u64)>,
    pivot: u64,
) -> U256 {
    match xone_chainspec::v2_total_difficulty(spec.genesis_hash, pivot) {
        Some(td) => U256::from(td),
        None => pivot_td(headers, statuses, pivot),
    }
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
    // a peer that answered "no data" at the last pivot may serve the next one; a peer that timed
    // out keeps those faults until it answers, or it is the source again each cycle
    d.faults.repivot();
    // a peer that is at genesis, on an old chain or does not answer is a fault of that peer: the
    // next pivot asks another, and the sync waits for a usable one instead of ending
    // a pivot that fails only because no snap/1 peer is left waits for one, as the first wait
    // does; any other fault ends after PIVOT_WAIT
    let began = Instant::now();
    let r = until_snap_peer_ending(
        d,
        |d| {
            pivot_tries(
                d,
                |d| &mut d.pivot,
                |d, p| d.fault(p),
                |d| pivot_once(d, cfg, spec, pins),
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
                "snap: {}{}",
                no_server_hint(spec.chain_id, d.known.len(), began.elapsed(), e),
                d.pivot.rejoins()
            );
            fallback_tick(cfg, e)
        },
    );
    d.want_snap
        .store(false, std::sync::atomic::Ordering::Relaxed);
    r
}

/// Faults per peer. [`Faults::repivot`] clears them for a fresh pivot except the timeouts of a
/// peer that has not answered a snap request since: a peer that keeps timing out stays behind the
/// peers that serve instead of being the source again on each cycle.
#[derive(Default)]
struct Faults {
    all: HashMap<PeerId, u32>,
    timeouts: HashMap<PeerId, u32>,
}

impl Faults {
    fn get(&self, p: &PeerId) -> u32 {
        self.all.get(p).copied().unwrap_or(0)
    }

    fn fault(&mut self, p: &PeerId) {
        *self.all.entry(*p).or_default() += 1;
    }

    fn timed_out(&mut self, p: &PeerId) {
        self.fault(p);
        *self.timeouts.entry(*p).or_default() += 1;
    }

    /// `p` answered a snap request: its timeouts are forgotten at the next pivot.
    fn answered(&mut self, p: &PeerId) {
        self.timeouts.remove(p);
    }

    /// A fresh pivot: only the timeouts of the peers that have not answered since are kept.
    fn repivot(&mut self) {
        self.all.clone_from(&self.timeouts);
    }
}

/// Body and receipt mismatches of one fetch (the pivot window, or the receipts below it), keyed by
/// peer identity.
#[derive(Default)]
struct WindowBodyFaults(HashMap<PeerId, u32>);

impl WindowBodyFaults {
    fn record(&mut self, peer: PeerId) -> u32 {
        let faults = self.0.entry(peer).or_default();
        *faults += 1;
        *faults
    }

    fn eligible(&self, peer: &PeerId) -> bool {
        self.0.get(peer).copied().unwrap_or(0) < MAX_PEER_FAILURES
    }
}

/// The pivot cooldown: the source each pivot try asks ([`PivotCool::ask`]) and the peers not asked
/// for a pivot again before an instant. Kept by full peer id, so a peer that drops and dials back
/// is still cooling.
#[derive(Default)]
struct PivotCool {
    asked: Option<PeerId>,
    until: HashMap<PeerId, Instant>,
    /// the peers that failed in the current pivot wait: true when a fault of the peer in this wait
    /// was [`SnapSyncError::PivotState`] (it cannot serve the pivot state); a later plain fault
    /// does not clear it
    window: HashMap<PeerId, bool>,
    /// the pivot faults already said in this sync run ([`no_pivot_line`])
    told: Told,
    /// the reconnects of each peer in this sync run, by full id ([`Self::joined`])
    joins: HashMap<PeerId, u64>,
}

/// The lines already said, each with when it was last said and how often it came again since. On
/// Apothem a peer that never answers an eth request redialled every 3 s, and its fault was logged
/// with the full hint each time.
#[derive(Default)]
struct Told(HashMap<String, (Instant, u64)>);

impl Told {
    /// Whether `line` is said at `now`: the first time, and then at most every [`PIVOT_LOG`].
    /// `Some(n)`: say it, with `n` repeats not said since it was last said.
    fn due(&mut self, line: &str, now: Instant) -> Option<u64> {
        if self.0.len() > 64 {
            // only lines said long enough ago to be said again at once, with no repeat left to
            // report, are forgotten
            self.0
                .retain(|_, (t, n)| *n > 0 || now.duration_since(*t) < PIVOT_LOG);
        }
        match self.0.get_mut(line) {
            Some((t, n)) if now.duration_since(*t) < PIVOT_LOG => {
                *n += 1;
                None
            }
            Some((t, n)) => {
                *t = now;
                Some(std::mem::take(n))
            }
            None => {
                self.0.insert(line.to_owned(), (now, 0));
                Some(0)
            }
        }
    }
}

impl PivotCool {
    /// A pivot try starts: no source asked yet, so a fault before [`Self::ask`] cools no one (not
    /// the source of an earlier try that succeeded).
    fn begin(&mut self) {
        self.asked = None;
    }

    /// A pivot try takes its head from `src`, the only way it gets a source: none is
    /// [`SnapSyncError::NoSnap`].
    fn ask(&mut self, src: Option<PeerId>) -> R<PeerId> {
        self.asked = src;
        src.ok_or(SnapSyncError::NoSnap(Duration::ZERO))
    }

    /// A pivot try failed with `e`. The peer `e` names cools down, connected or not: on Apothem
    /// a peer that timed out and dropped was not found among the connected peers, the healthy
    /// source cooled instead, and only the peer that never answers was left to ask. A
    /// fault that names no peer cools the source this try asked, not a peer picked afterwards.
    /// Returns the peer cooled.
    fn fault(&mut self, e: &SnapSyncError, now: Instant) -> Option<PeerId> {
        let asked = self.asked.take();
        let p = match e {
            SnapSyncError::Peer { peer, .. } => Some(*peer),
            SnapSyncError::PivotState { peer, why } => {
                eprintln!(
                    "snap: peer {} is excluded as pivot source for {} min: it cannot serve the pivot state ({why}); waiting for another snap/1 peer",
                    short(peer),
                    NO_STATE_COOLDOWN.as_secs() / 60
                );
                self.cool(*peer, now + NO_STATE_COOLDOWN);
                self.window.insert(*peer, true);
                return Some(*peer);
            }
            _ => asked,
        }?;
        self.cool(p, now + PIVOT_COOLDOWN);
        self.window.entry(p).or_insert(false);
        Some(p)
    }

    /// `p` cools until `until` at least: a shorter cooldown never cuts a longer one short (a plain
    /// fault after a no-state fault keeps the [`NO_STATE_COOLDOWN`]).
    fn cool(&mut self, p: PeerId, until: Instant) {
        let t = self.until.entry(p).or_insert(until);
        *t = (*t).max(until);
    }

    fn cooling(&self, p: &PeerId, now: Instant) -> bool {
        self.until.get(p).is_some_and(|t| *t > now)
    }

    /// `p` connected: true the first time in this sync run, when its line is printed. A reconnect
    /// is counted, not printed, and shown in the waiting lines ([`Self::rejoins`]).
    fn joined(&mut self, p: &PeerId) -> bool {
        let n = self.joins.entry(*p).and_modify(|n| *n += 1).or_insert(0);
        *n == 0
    }

    /// The reconnects not printed, for a waiting line: empty when no peer reconnected.
    fn rejoins(&self) -> String {
        let mut again: Vec<_> = self.joins.iter().filter(|(_, n)| **n > 0).collect();
        if again.is_empty() {
            return String::new();
        }
        again.sort_by_key(|(p, n)| (std::cmp::Reverse(**n), **p));
        let list: Vec<_> = again
            .iter()
            .take(4)
            .map(|(p, n)| format!("{} {n}x", short(p)))
            .collect();
        let more = again.len().saturating_sub(list.len());
        format!(
            ". Reconnects not logged in this run: {}{}.",
            list.join(", "),
            if more > 0 {
                format!(" and {more} more peer(s)")
            } else {
                String::new()
            }
        )
    }

    /// A pivot wait starts: the peers that failed in an earlier wait do not count.
    fn new_window(&mut self) {
        self.window.clear();
    }

    /// Every peer that failed a pivot try in this wait cannot serve the pivot state: the give-up
    /// of the wait says so, not any last fault that happened to come after.
    fn all_stateless(&self) -> bool {
        !self.window.is_empty() && self.window.values().all(|s| *s)
    }

    /// A peer failed a pivot try in this wait: its give-up is "no usable snap peer yet".
    fn any_failed(&self) -> bool {
        !self.window.is_empty()
    }
}

/// Peers within this share (1/100) of the best Status rank are candidates for the pivot.
const NEAR_BEST_DIV: u64 = 100;

/// How long a peer whose pivot failed is left alone: the next try goes to another peer at once.
const PIVOT_COOLDOWN: Duration = Duration::from_secs(300);

/// How long a peer that cannot serve the state at a pivot root stays out of the pivot choice. A
/// re-pivot does not clear it (the only snap/1 peer was picked again every 5 minutes).
const NO_STATE_COOLDOWN: Duration = Duration::from_secs(30 * 60);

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
            | SnapSyncError::PivotState { .. }
            | SnapSyncError::BehindPins { .. }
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

/// The pivot tries of one window ([`retry_on_peer_fault`] under [`PIVOT_WAIT`]). Each try starts
/// with no source asked ([`PivotCool::begin`]); a try that fails cools the peer its fault names,
/// else the source it asked, and `charge`s that peer. The peer that failed cools down, not the
/// pivot source when another peer failed (a peer without the window's bodies cooled the only
/// snap/1 peer for 300 s; a peer that timed out and dropped cooled the Apothem source).
fn pivot_tries<C, T>(
    c: &mut C,
    cool: impl Fn(&mut C) -> &mut PivotCool,
    charge: impl Fn(&mut C, &PeerId),
    once: impl FnMut(&mut C) -> R<T>,
    pause: impl FnMut(&mut C) -> R<()>,
) -> R<T> {
    pivot_tries_saying(c, cool, charge, once, pause, |l| eprintln!("snap: {l}"))
}

/// [`pivot_tries`], with the waiting lines given to `say`. A fault already said in this sync run
/// is said again at most every [`PIVOT_LOG`], with how often it came meanwhile ([`Told`]); a fault
/// that names another peer or another reason is said at once.
fn pivot_tries_saying<C, T>(
    c: &mut C,
    cool: impl Fn(&mut C) -> &mut PivotCool,
    charge: impl Fn(&mut C, &PeerId),
    mut once: impl FnMut(&mut C) -> R<T>,
    pause: impl FnMut(&mut C) -> R<()>,
    mut say: impl FnMut(&str),
) -> R<T> {
    let cool = &cool;
    cool(c).new_window();
    let r = retry_on_peer_fault_saying(
        c,
        PIVOT_WAIT,
        |c| {
            cool(c).begin();
            once(c)
        },
        |c, e| {
            if let Some(p) = cool(c).fault(e, Instant::now()) {
                charge(c, &p);
            }
        },
        pause,
        |c, e, left| {
            let pc = cool(c);
            if let Some(l) = no_pivot_line(&mut pc.told, e, left, Instant::now()) {
                say(&format!("{l}{}", pc.rejoins()));
            }
        },
    );
    match r {
        Err(e) if is_peer_fault(&e) && cool(c).all_stateless() => Err(SnapSyncError::NoPivotPeer(
            format!("every snap/1 peer tried lacks the state at the pivot root; last: {e}"),
        )),
        // a wait in which peers failed and none gave a pivot ends with exit 9, so a supervisor
        // with Restart=on-failure starts it again; a wait no peer was tried in keeps waiting
        Err(e) if is_peer_fault(&e) && cool(c).any_failed() => {
            Err(SnapSyncError::NoPivotPeer(format!(
                "no snap/1 peer gave a usable pivot within the {} s pivot wait; last: {e}",
                PIVOT_WAIT.as_secs()
            )))
        }
        r => r,
    }
}

/// Runs `once` until it succeeds or fails with something other than a peer fault. After a peer
/// fault `fault` charges the peer (it is given the fault) and `pause` waits, then the pivot is tried again (with another
/// peer, or a better one that connected meanwhile); `wait` after the first fault ends the retries
/// and the last fault is returned.
#[cfg(test)]
fn retry_on_peer_fault<C, T>(
    c: &mut C,
    wait: Duration,
    once: impl FnMut(&mut C) -> R<T>,
    fault: impl FnMut(&mut C, &SnapSyncError),
    pause: impl FnMut(&mut C) -> R<()>,
) -> R<T> {
    let mut told = Told::default();
    retry_on_peer_fault_saying(c, wait, once, fault, pause, |_, e, left| {
        if let Some(l) = no_pivot_line(&mut told, e, left, Instant::now()) {
            eprintln!("snap: {l}");
        }
    })
}

/// [`retry_on_peer_fault`], with each fault and the time left given to `say`, which decides what
/// is logged ([`no_pivot_line`]).
fn retry_on_peer_fault_saying<C, T>(
    c: &mut C,
    wait: Duration,
    mut once: impl FnMut(&mut C) -> R<T>,
    mut fault: impl FnMut(&mut C, &SnapSyncError),
    mut pause: impl FnMut(&mut C) -> R<()>,
    mut say: impl FnMut(&mut C, &SnapSyncError, Duration),
) -> R<T> {
    let mut until: Option<Instant> = None;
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
        say(c, &e, until - now);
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
#[cfg(test)]
fn until_snap_peer<C, T>(
    c: &mut C,
    once: impl FnMut(&mut C) -> R<T>,
    mut hint: impl FnMut(&mut C, &SnapSyncError),
) -> R<T> {
    until_snap_peer_ending(c, once, |c, e| {
        hint(c, e);
        Ok(())
    })
}

/// [`until_snap_peer`], where `hint` may end the wait with an error (the
/// `--snap.fallback-full-after` count of [`fallback_tick`]).
fn until_snap_peer_ending<C, T>(
    c: &mut C,
    mut once: impl FnMut(&mut C) -> R<T>,
    mut hint: impl FnMut(&mut C, &SnapSyncError) -> R<()>,
) -> R<T> {
    loop {
        match once(c) {
            Err(e @ (SnapSyncError::NoSnap(_) | SnapSyncError::NoPeers(_))) => hint(c, &e)?,
            r => return r,
        }
    }
}

/// One wait that ended without a usable snap/1 pivot (`e`), counted for
/// `--snap.fallback-full-after` ([`super::snapfallback`]): `Ok` keeps the behaviour without the
/// flag (wait on, or exit 9), [`SnapSyncError::FallbackFull`] ends the snap sync so the start goes
/// on in full sync. A count that cannot be written never switches.
pub(crate) fn fallback_tick(cfg: &Config, e: &SnapSyncError) -> R<()> {
    use super::snapfallback::{record, Next};
    match record(&cfg.datadir, cfg.sync.snap_fallback_full_after) {
        Ok(Next::Off) => Ok(()),
        Ok(Next::Wait(n, after)) => {
            eprintln!(
                "snap: --snap.fallback-full-after {after}: wait {n} without a usable snap/1 pivot; full sync after {} more",
                after - n
            );
            Ok(())
        }
        Ok(Next::FallBack(n, after)) => Err(SnapSyncError::FallbackFull(format!(
            "{n} wait(s) in a row ended without a usable snap/1 pivot (--snap.fallback-full-after {after}); last: {e}"
        ))),
        Err(w) => {
            eprintln!(
                "snap: --snap.fallback-full-after: the count could not be written ({w}); not switching"
            );
            Ok(())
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
fn no_pivot_hint(e: &SnapSyncError, left: Duration, again: u64) -> String {
    let again = if again > 0 {
        format!("; {again} more time(s) since it was last logged")
    } else {
        String::new()
    };
    format!(
        "no usable peer for a pivot ({e}{again}); trying another and waiting for a better one (gives up in {} s). {SNAP_FIXES}",
        left.as_secs()
    )
}

/// The [`no_pivot_hint`] of the fault `e` when it is due at `now`: a new fault (another peer or
/// another reason) at once, the same fault again at most every [`PIVOT_LOG`] with its repeats.
fn no_pivot_line(
    told: &mut Told,
    e: &SnapSyncError,
    left: Duration,
    now: Instant,
) -> Option<String> {
    // keyed by the full peer id: the message shows only its first 4 bytes
    let key = match e {
        SnapSyncError::Peer { peer, .. } | SnapSyncError::PivotState { peer, .. } => {
            format!("{peer} {e}")
        }
        _ => e.to_string(),
    };
    let again = told.due(&key, now)?;
    Some(no_pivot_hint(e, left, again))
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
    // a consensus client that is slow or has no finalized block yet is waited for (bounded); the
    // download then goes on over the rows it holds instead of the process ending
    let mut stopped = None;
    let fin = gaprpc::beacon_finalized_retrying(
        url,
        &mut |w| match d.idle(w) {
            Ok(()) => true,
            Err(e) => {
                stopped = Some(e);
                false
            }
        },
        &mut |l| eprintln!("snap: {l}"),
    );
    if let Some(e) = stopped {
        return Err(e);
    }
    let fin = fin.map_err(|e| SnapSyncError::Io(format!("--snap.beacon: {e}")))?;
    let src = d.pivot.ask(d.source())?;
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

/// `--snap.pin-chain`: walks the headers of `src` from a pin (operator or reached by an earlier walk)
/// up to the epoch switch `switch` through [`PinChain`], each switch on the way bound to the 0x88
/// pool of its gap block proven against that block's state root ([`gap_pool`]). `None` when the
/// header of every pin below the switch, fetched by its hash, is not a V2 epoch switch with a list:
/// an operator matter, so the caller stops with `PinsStale` and the peer is not blamed. A peer that
/// does not serve the pinned header by its hash, or the linked run from the pin's gap block to it,
/// has that pin skipped for an older one, and is blamed (the pivot retried elsewhere) when no pin
/// walks; a walk that fails past the pin is the peer's fault at once.
// ponytail: the first walk from an old pin reads every header between it and the pivot (Apothem
// makes ~43k a day) and proves one pool per epoch; the reached switch is kept in `d.chained`, so
// a re-pivot walks only the new epochs.
fn pin_chain(
    d: &mut Drv<'_>,
    cfg: &Config,
    src: PeerId,
    spec: &ChainSpec,
    pins: &[(u64, B256)],
    switch: (u64, B256),
    top: u64,
) -> R<Option<Walked>> {
    let all: Vec<(u64, B256)> = pins.iter().chain(d.chained.keys()).copied().collect();
    let mut s = PinPeer {
        d,
        cfg,
        src,
        top,
        scfg: client::Config::default(),
        k88: keccak256(validator_0x88::ADDRESS),
    };
    match walk_pins(spec, &mut s, &all, switch, HEADERS) {
        Ok(Some(w)) => {
            // from a switch an earlier walk reached: count from the pin that walk started at
            let epochs = d.chained.get(&w.pin).copied().unwrap_or(0) + w.epochs;
            d.chained.entry(switch).or_insert(epochs);
            Ok(Some(Walked { epochs, ..w }))
        }
        Ok(None) => Ok(None),
        Err(PinWalk::Source(e)) => Err(e),
        Err(PinWalk::Peer(why)) => Err(bad(&src, why)),
    }
}

/// The pin line of a pivot a `--snap.pin-chain` walk reached (start log and `snap-pivot.txt`).
fn walked_source(w: &Walked, pins_label: &str) -> String {
    format!(
        "pin {} {} ({pins_label} or an earlier walk), walked to the switch over linked headers with each switch's QC checked against the list before it and its list against the 0x88 pool proven at its gap block (--snap.pin-chain); epochs walked: {}",
        w.pin.0, w.pin.1, w.epochs
    )
}

/// The pin line of a pivot whose switch an earlier walk of this run reached.
fn chained_source(switch: (u64, B256), epochs: u64) -> String {
    format!(
        "switch {} {} reached by an earlier --snap.pin-chain walk of this run; epochs walked: {epochs}",
        switch.0, switch.1
    )
}

/// The pivot peer and the gap-state source, as [`walk_pins`] reads them.
struct PinPeer<'a, 'b> {
    d: &'a mut Drv<'b>,
    cfg: &'a Config,
    src: PeerId,
    top: u64,
    scfg: client::Config,
    k88: B256,
}

impl PinSource for PinPeer<'_, '_> {
    type Err = SnapSyncError;
    fn by_hash(&mut self, hash: B256) -> R<Vec<Header>> {
        self.d.headers_from(self.src, Origin::Hash(hash), 1)
    }
    fn by_number(&mut self, from: u64, amount: u64) -> R<Vec<Header>> {
        self.d.headers_from(self.src, Origin::Number(from), amount)
    }
    fn pool(&mut self, gap: u64, root: B256) -> R<Vec<Address>> {
        gap_pool(self.d, self.cfg, &self.scfg, root, gap, self.k88, self.top)
    }
}

fn pivot_once(d: &mut Drv<'_>, cfg: &Config, spec: &ChainSpec, pins: &[(u64, B256)]) -> R<Pivoted> {
    if spec.ethereum_rules {
        return pivot_eth(d, cfg, spec);
    }
    // ---- the head and the pivot
    let src = d.pivot.ask(d.pivot_src())?;
    // taken now: the source's network group stays claimed in [`agreeing`] after it drops
    let src_peer = d.peers.snapshot().into_iter().find(|p| p.id == src);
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
    let net = builtin_network(spec.chain_id);
    let checkpoints = Checkpoints {
        at: net.map_or(&[][..], xone_chainspec::Network::checkpoints),
        above: net.map_or(&[][..], xone_chainspec::Network::required_blocks),
    };
    check_required_run_with(&required, checkpoints, top, &headers, |n, ask| {
        if ask == Ask::Wait {
            return required_waiting(d, src, src_peer.as_ref(), n, lo, lo_hash);
        }
        let own = d
            .headers_from(src, Origin::Number(n), 1)?
            .first()
            .filter(|h| h.number == n)
            .map(Header::hash);
        match own {
            Some(x) => Ok(Served::Hash(x)),
            // a snap-synced geth source has no header below its pivot (geth accepts that too)
            None => required_from_others(d, src, src_peer.as_ref(), n, lo, lo_hash),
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
        let pins_label = pins_label(cfg, spec.chain_id, pins);
        let (mut pins_now, mut source) = if pins.is_empty() {
            witness_kept(d, pv.switch_number, pv.switch_hash)?
        } else {
            (pins.to_vec(), pins_label.clone())
        };
        let switch = (pv.switch_number, pv.switch_hash);
        let mut covered = pins_now.contains(&switch) || pins_now.contains(&(a.number, a.hash));
        // a switch an earlier walk of this run reached: a re-pivot in its epoch, or the next
        // candidate after a verify_anchor miss, does not walk again from the old pin
        if let Some(&epochs) = d
            .chained
            .get(&switch)
            .filter(|_| cfg.sync.snap_pin_chain && !covered)
        {
            pins_now.push(switch);
            source = chained_source(switch, epochs);
            covered = true;
        }
        if cfg.sync.snap_pin_chain && !pins.is_empty() && !covered {
            if let Some(w) = pin_chain(d, cfg, src, spec, pins, switch, top)? {
                pins_now.push(switch);
                source = walked_source(&w, &pins_label);
            }
        }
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
            Err(AnchorError::NotPinned) => {
                return Err(not_pinned(
                    p,
                    pv.switch_number,
                    !pins.is_empty(),
                    &pins_now,
                    cfg.state_disk(),
                ));
            }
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
    let td = installed_td(
        spec,
        &headers,
        d.known.values().map(|p| (p.head, p.rank)),
        pivot,
    );
    eprintln!(
        "snap: total difficulty {td} at the pivot (0: unknown): the pinned V2-switch value plus one per V2 block on XDC mainnet and Apothem, else the value most peers' Statuses agree on through the linked headers; source peer {} gave td {} at block {}",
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
    let mut chunk_faults = WindowBodyFaults::default();
    let pivot_src = src;
    let mut src = src;
    while !todo.is_empty() {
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
                let faults = chunk_faults.record(src);
                if faults >= MAX_PEER_FAILURES {
                    eprintln!(
                        "snap: excluding peer {} from this window after {faults} body or receipt mismatches ({e})",
                        short(&src)
                    );
                } else {
                    eprintln!(
                        "snap: peer {} served a body or receipts that do not match the header ({e}); retrying the chunk (peer fault {faults} of {MAX_PEER_FAILURES})",
                        short(&src)
                    );
                }
                src = d
                    .pick_where(false, |peer| chunk_faults.eligible(peer))
                    .ok_or(e)?;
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
                            // the source still answers but has no data at the pivot's root:
                            // a stateless peer, kept out for a long cool-down, so a fresh pivot
                            // is tried instead of ending the sync. A disconnect or a transient
                            // error is a plain peer fault (short cool-down); the message keeps
                            // what would end it ({e})
                            let why = format!("the walk back of gap block {g} failed: {r} ({e})");
                            walk_failure(d.known.contains_key(&pivot_src), &r, &pivot_src, why)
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
) -> Result<Vec<Address>, ReplayErr> {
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
            .map_err(pivot_account_err)?
            .ok_or_else(|| ReplayErr::NoState("no 0x88 account at the pivot".into()))?;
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
            )
            .into());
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
    let got = fetch_checked(
        d,
        todo,
        first,
        |d, src, chunk| {
            let hashes: Vec<B256> = chunk.iter().map(|h| h.hash()).collect();
            let bodies = match d.eth(src, |id| Eth::GetBlockBodies {
                id,
                hashes: hashes.clone(),
            })? {
                Eth::BlockBodies { bodies, .. } => bodies,
                _ => vec![],
            };
            let receipts = d.receipts(src, hashes)?;
            Ok((bodies, receipts))
        },
        |src, chunk, (bodies, receipts)| {
            let got = bodies.len().min(receipts.len());
            if got == 0 {
                return Err(bad(&src, "no bodies or receipts"));
            }
            let ok = check_chunk(verifier, chain_id, chunk, bodies, receipts, got)?;
            Ok(ok.into_iter().map(|(h, _, r, _)| (h.number, r)).collect())
        },
        |d, src| d.fault(src),
        |d, eligible| d.pick_where(false, eligible),
    )?;
    Ok(got.into_iter().collect())
}

/// Fetches `todo` chunk by chunk, from `first` until a chunk fails: `ask` sends one chunk's request
/// (its error ends the fetch) and `check` matches the answer against the headers. A mismatch is
/// charged to the peer with `fault`; from the first one on, each chunk goes to the snap peer `pick`
/// takes among the eligible ones. A peer with [`MAX_PEER_FAILURES`] mismatches in this fetch is not
/// eligible, and the fetch ends with the last mismatch only when no eligible peer is left.
fn fetch_checked<S, A, T>(
    st: &mut S,
    todo: &[&Header],
    first: PeerId,
    mut ask: impl FnMut(&mut S, PeerId, &[&Header]) -> R<A>,
    check: impl Fn(PeerId, &[&Header], A) -> R<Vec<T>>,
    mut fault: impl FnMut(&mut S, &PeerId),
    mut pick: impl FnMut(&mut S, &dyn Fn(&PeerId) -> bool) -> Option<PeerId>,
) -> R<Vec<T>> {
    let mut out = Vec::new();
    let mut todo = todo.to_vec();
    let mut faults = WindowBodyFaults::default();
    let mut src = first;
    while !todo.is_empty() {
        let chunk: Vec<&Header> = todo.iter().take(BODIES).copied().collect();
        let answer = ask(st, src, &chunk)?;
        match check(src, &chunk, answer) {
            Ok(ok) => {
                todo.drain(..ok.len());
                out.extend(ok);
                if !faults.0.is_empty() && !todo.is_empty() {
                    src = pick(st, &|p| faults.eligible(p))
                        .ok_or(SnapSyncError::NoSnap(Duration::ZERO))?;
                }
            }
            Err(e) => {
                faults.record(src);
                fault(st, &src);
                src = pick(st, &|p| faults.eligible(p)).ok_or(e)?;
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
        SnapSyncError::Gap { why, .. } => {
            gaprpc::state_unavailable(why) || gaprpc::no_such_method(why)
        }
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
    let Some(urls) = cfg.sync.snap_gap_rpc.as_deref().map(gaprpc::urls) else {
        return Err(SnapSyncError::GapSource { number: g });
    };
    // each source in turn: one that is busy past its retries, out of its window or
    // unreachable hands the block to the next; the error of the last one is the result
    let mut last = SnapSyncError::GapSource { number: g };
    for (i, url) in urls.iter().enumerate() {
        let host = gaprpc::host_of(url);
        let tried = gaprpc::Rpc::new(url, g).and_then(|mut rpc| {
            gaprpc::pool(&mut rpc, root, g).map(|pool| (pool, rpc.requests, rpc.retries))
        });
        match tried {
            Ok((pool, requests, retries)) => {
                eprintln!(
                    "snap: gap block {g} root {root}: 0x88 pool of {} candidates from --snap.gap-rpc {host}, {requests} eth_getProof requests ({retries} retried), every proof verified against the header's state root",
                    pool.len()
                );
                return Ok(pool);
            }
            Err(e) => {
                last = if gaprpc::state_unavailable(&e) {
                    SnapSyncError::GapRpcPruned {
                        number: g,
                        below: top.saturating_sub(g),
                        host: host.clone(),
                        why: e.clone(),
                    }
                } else {
                    gerr(format!("--snap.gap-rpc {host}: {e}"))
                };
                if i + 1 < urls.len() {
                    eprintln!(
                        "snap: gap block {g}: --snap.gap-rpc {host} did not serve it ({e}); trying the next source"
                    );
                }
            }
        }
    }
    Err(last)
}

/// How far below its head each `--snap.gap-rpc` node is asked for the 0x88 state at the start: the
/// gap blocks of a pivot lie 780 to 974 blocks below the head.
const GAP_PROBE_DEPTH: u64 = 1000;

/// What the start-time probe found for one `--snap.gap-rpc` node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GapRpc {
    Usable,
    NoProof,
    Pruned,
    /// not reachable or an answer that is not about state: left to the gap phase
    Unknown,
}

/// Refuse the start: nodes are named, every one of them is unusable, and no snap/1 peer is
/// configured, so no gap block could ever be served.
fn gap_sources_hopeless(found: &[GapRpc], peers_configured: bool) -> bool {
    !found.is_empty()
        && !peers_configured
        && found
            .iter()
            .all(|f| matches!(f, GapRpc::NoProof | GapRpc::Pruned))
}

/// A peer is configured by the operator: `--bootnodes`, or a static or trusted nodes file.
fn snap_peers_configured(cfg: &Config) -> bool {
    !cfg.p2p.bootnodes.is_empty()
        || ["static-nodes.json", "trusted-nodes.json"]
            .iter()
            .any(|f| cfg.datadir.join(f).exists())
}

/// Whether the rules of block `head` read the 0x88 candidate pool of a gap block (the V2 gap
/// snapshot, `Rule::GapPool`): every block past the V2 switch, mainnet included. Not the standby
/// pool rule (`retention::pool_needed`), which mainnet's fork rows leave off.
fn gap_pool_read_at(spec: &ChainSpec, head: u64) -> bool {
    use xone_sync::bootstrap::retention::{Class, Rule};
    Rule::GapPool
        .lookback(spec, head)
        .is_ok_and(|r| r.iter().any(|(c, _)| *c == Class::GapSnapshot))
}

/// on a network whose rules read the 0x88 candidate pool, ask each `--snap.gap-rpc` node for
/// the 0x88 state [`GAP_PROBE_DEPTH`] blocks below its head before any download, and log one line
/// per node (`usable`, `no eth_getProof`, `pruned`). The gap blocks of a pivot are about
/// three epochs below the head, so a node without that state cannot serve them and is not
/// asked again. `Some(kept)` when at least one node is unusable: `kept` lists the
/// others (`None` when none is left), and the gap phase then takes its pools from them and the other
/// sources, the walk back from the pivot's 0x88 state included. `None`: every node is kept. A node
/// that cannot be reached, or answers anything else, is left to the gap phase. When every node is
/// unusable and no snap/1 peer is configured the start is refused ([`SnapSyncError::NoUsableSource`]).
fn gap_rpc_preflight(cfg: &Config, spec: &ChainSpec) -> R<Option<Option<String>>> {
    gap_rpc_preflight_to(cfg, spec, &mut |l| eprintln!("{l}"))
}

/// [`gap_rpc_preflight`] with its lines written to `log`.
fn gap_rpc_preflight_to(
    cfg: &Config,
    spec: &ChainSpec,
    log: &mut dyn FnMut(String),
) -> R<Option<Option<String>>> {
    let Some(all) = cfg.sync.snap_gap_rpc.as_deref().map(gaprpc::urls) else {
        return Ok(None);
    };
    let depth = GAP_PROBE_DEPTH;
    let (mut kept, mut found) = (Vec::new(), Vec::new());
    for url in &all {
        let host = gaprpc::host_of(url);
        let f = match gaprpc::probe_state(url, depth, |head| gap_pool_read_at(spec, head)) {
            Ok(None) => GapRpc::Usable,
            Ok(Some((head, n))) => {
                log(format!(
                    "snap: --snap.gap-rpc {host}: usable, holds the 0x88 state at block {n} ({depth} blocks below its head {head})"
                ));
                GapRpc::Usable
            }
            Err(gaprpc::Probe::Pruned { head, number, why }) => {
                log(format!(
                    "snap: --snap.gap-rpc {host}: pruned, no 0x88 state at block {number} ({} blocks below its head {head}): {why}; it is not asked for gap pools",
                    head.saturating_sub(number)
                ));
                GapRpc::Pruned
            }
            Err(gaprpc::Probe::NoProof(why)) => {
                log(format!(
                    "snap: --snap.gap-rpc {host}: no eth_getProof ({why}); it is not asked for gap pools"
                ));
                GapRpc::NoProof
            }
            Err(gaprpc::Probe::Other(e)) => {
                log(format!(
                    "snap: --snap.gap-rpc {host}: state check skipped: {e}"
                ));
                GapRpc::Unknown
            }
        };
        if matches!(f, GapRpc::Usable | GapRpc::Unknown) {
            kept.push(*url);
        }
        found.push(f);
    }
    if gap_sources_hopeless(&found, snap_peers_configured(cfg)) {
        return Err(SnapSyncError::NoUsableSource(format!(
            "none of the {} --snap.gap-rpc node(s) serves eth_getProof for the 0x88 state {depth} blocks below its head, and no snap/1 peer is configured (--bootnodes, static-nodes.json). Name an archive RPC (docs/ops/snapshot.md, \"Gap RPC requirements\") or a snap/1 peer",
            all.len()
        )));
    }
    Ok((kept.len() < all.len()).then(|| (!kept.is_empty()).then(|| kept.join(","))))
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
/// `src_peer` is the source's snapshot from when it was chosen, so its network group is claimed
/// even when the source has dropped since.
fn required_from_others(
    d: &mut Drv<'_>,
    src: PeerId,
    src_peer: Option<&PeerSnapshot>,
    n: u64,
    lo: u64,
    lo_hash: B256,
) -> R<Served> {
    let mut answers = Vec::new();
    ask_required(d, src, n, lo, lo_hash, &mut answers)?;
    let mut peers: Vec<PeerSnapshot> = src_peer.into_iter().cloned().collect();
    peers.extend(d.peers.snapshot());
    Ok(served_of(n, lo, lo_hash, src, &peers, &answers))
}

/// [`required_from_others`] that, while no other peer serves `n` or confirms the source's chain
/// at `lo`, takes the peers that connect for up to [`PEER_WAIT`] / 2 (as the switch vote does,
/// [`witness`]) and asks them too. Answers are kept by node id, so a peer that drops and dials
/// back between two asks (seen on Apothem bootnodes every few seconds) counts once, and one that
/// answered before it dropped still counts. Nothing here trusts one peer: a skip still needs a
/// second distinct node id on the source's header at `lo` ([`check_required_run_with`]).
fn required_waiting(
    d: &mut Drv<'_>,
    src: PeerId,
    src_peer: Option<&PeerSnapshot>,
    n: u64,
    lo: u64,
    lo_hash: B256,
) -> R<Served> {
    let give_up = Instant::now() + PEER_WAIT / 2;
    let mut answers = Vec::new();
    let mut seen: Vec<PeerSnapshot> = src_peer.into_iter().cloned().collect();
    loop {
        ask_required(d, src, n, lo, lo_hash, &mut answers)?;
        for p in d.peers.snapshot() {
            if !seen.iter().any(|q| q.id == p.id) {
                seen.push(p);
            }
        }
        let done = pick_required(&seen, lo_hash, src, &answers).is_some()
            || agreeing(&seen, lo_hash, src, &answers) > 0;
        if done || Instant::now() >= give_up {
            return Ok(served_of(n, lo, lo_hash, src, &seen, &answers));
        }
        let pause = (Instant::now() + Duration::from_secs(5)).min(give_up);
        while d.next(pause)?.is_some() {}
    }
}

/// Asks the connected peers other than `src` for their headers at `lo` and, when that is the
/// source's, at `n`; each answer `(peer, hash at lo, hash at n)` goes into `answers`, one per node
/// id. A peer whose earlier answer had no header at `lo` is asked again; at most
/// [`REQUIRED_ASKS`] peers with an answer at `lo` are kept.
fn ask_required(
    d: &mut Drv<'_>,
    src: PeerId,
    n: u64,
    lo: u64,
    lo_hash: B256,
    answers: &mut Vec<(PeerId, Option<B256>, Option<B256>)>,
) -> R<()> {
    let done: HashSet<PeerId> = answers
        .iter()
        .filter(|(_, at_lo, _)| at_lo.is_some())
        .map(|(p, _, _)| *p)
        .collect();
    let room = REQUIRED_ASKS.saturating_sub(done.len());
    let ids: Vec<PeerId> = d
        .known
        .keys()
        .copied()
        .filter(|p| *p != src && !done.contains(p))
        .take(room)
        .collect();
    for p in ids {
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
        answers.retain(|(q, _, _)| *q != p);
        answers.push((p, at_lo, at_n));
    }
    Ok(())
}

/// What `answers` give for required height `n` (see [`Served`]), logged. `peers` is the
/// snapshot used by [`agreeing`]: in a wait, it is the peers seen across the rounds, so a
/// peer that answered and then dropped still counts under the same vote rules.
fn served_of(
    n: u64,
    lo: u64,
    lo_hash: B256,
    src: PeerId,
    peers: &[PeerSnapshot],
    answers: &[(PeerId, Option<B256>, Option<B256>)],
) -> Served {
    let got = pick_required(peers, lo_hash, src, answers);
    let agree = agreeing(peers, lo_hash, src, answers);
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
    match got {
        Some((_, x)) => Served::Hash(x),
        None => Served::Unserved { agree },
    }
}

/// How many votes among `answers` (`PeerId`, hash at `lo`, hash at `n`) carry the source's hash
/// at `lo`, counted by the rules of the pin tally ([`votes_of`]): only a peer we dialled, or a
/// trusted or static one, and one per network group, so an inbound stranger or sybil ids on one
/// host do not vouch for the source. One node that reconnects counts once, and the source's own
/// id never counts even under another connection. The source votes first, so its own network
/// group is taken (even when it dialled us) and another id on the source's host never confirms
/// it; that vote is then dropped. A source missing from `peers` leaves its group unknown, so
/// nothing confirms it (fail closed).
fn agreeing(
    peers: &[PeerSnapshot],
    lo_hash: B256,
    src: PeerId,
    answers: &[(PeerId, Option<B256>, Option<B256>)],
) -> usize {
    let mut peers = peers.to_vec();
    let Some(s) = peers.iter_mut().find(|p| p.id == src) else {
        return 0;
    };
    s.inbound = false;
    let on_ours = std::iter::once((src, lo_hash))
        .chain(
            answers
                .iter()
                .filter(|(who, at_lo, _)| *who != src && *at_lo == Some(lo_hash))
                .map(|(who, _, _)| (*who, lo_hash)),
        )
        .collect();
    votes_of(&peers, on_ours).len() - 1
}

/// The first answer `(peer, hash at lo, hash at n)` whose `lo` hash is ours, that holds `n`, and
/// whose peer may confirm the source by the rules of [`agreeing`] (dialled, off the source's
/// network group): a standalone hash at `n` vouches for the source's chain at least as much as
/// agreement at `lo` does.
fn pick_required(
    peers: &[PeerSnapshot],
    lo_hash: B256,
    src: PeerId,
    answers: &[(PeerId, Option<B256>, Option<B256>)],
) -> Option<(PeerId, B256)> {
    answers.iter().find_map(|a| {
        (agreeing(peers, lo_hash, src, std::slice::from_ref(a)) == 1).then_some(())?;
        a.2.map(|x| (a.0, x))
    })
}

/// How a required height is asked for in [`check_required_run_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ask {
    /// Of the source, then of the peers connected now.
    Once,
    /// Again, after the first ask found nothing: the peers that connect within a short wait are
    /// asked too ([`required_waiting`]).
    Wait,
}

/// The built-in checkpoints of the network (`at`) and the built-in required entries they were
/// read above (`above`): a checkpoint stands in only for one of those entries, unchanged.
#[derive(Debug, Clone, Copy, Default)]
struct Checkpoints<'a> {
    at: &'a [(u64, B256)],
    above: &'a [(u64, B256)],
}

/// A built-in checkpoint more than this many blocks below the run is stale and not used (about
/// 90 days of 2 s blocks): a binary that old may predate a later reset of the network, and its
/// checkpoint would then vouch for the abandoned branch. The operator's `--eth.requiredblocks`
/// is still checked as before.
const CHECKPOINT_MAX_AGE: u64 = 3_900_000;

/// The built-in network whose chain id is `chain_id` (none: a private chain).
fn builtin_network(chain_id: u64) -> Option<xone_chainspec::Network> {
    xone_chainspec::Network::ALL
        .into_iter()
        .find(|n| n.try_spec().is_ok_and(|s| s.chain_id == chain_id))
}

/// The newest checkpoint of `cps` that may stand in for required `(n, want)` in a run
/// `lo..=top`: `(n, want)` is a built-in entry the checkpoints were read above (an operator who
/// replaced its hash gets no stand-in), the checkpoint is higher than `n` and not above `top`,
/// and it is at most [`CHECKPOINT_MAX_AGE`] blocks below `lo`.
fn checkpoint_for(
    cps: Checkpoints<'_>,
    (n, want): (u64, B256),
    lo: u64,
    top: u64,
) -> Option<(u64, B256)> {
    if !cps.above.contains(&(n, want)) {
        return None;
    }
    let c = cps
        .at
        .iter()
        .copied()
        .filter(|c| c.0 > n && c.0 <= top)
        .max_by_key(|c| c.0)?;
    let age = lo.saturating_sub(c.0);
    if age > CHECKPOINT_MAX_AGE {
        eprintln!(
            "snap: built-in checkpoint {} is {age} blocks below the downloaded headers (at most {CHECKPOINT_MAX_AGE}); \
             not used, this binary is too old to vouch for the chain",
            c.0
        );
        return None;
    }
    Some(c)
}

/// [`check_required_run_with`] without built-in checkpoints and without the wait for a second
/// peer.
#[cfg(test)]
fn check_required_run(
    required: &[(u64, B256)],
    top: u64,
    headers: &BTreeMap<u64, Header>,
    mut fetch: impl FnMut(u64) -> R<Served>,
) -> R<()> {
    check_required_run_with(
        required,
        Checkpoints::default(),
        top,
        headers,
        |n, ask| match ask {
            Ask::Once => fetch(n),
            Ask::Wait => Ok(Served::Unserved { agree: 0 }),
        },
    )
}

/// Every required height at or below `top` must carry its hash in the chain that ends at `top`:
/// from `headers` where they reach, else as the source or another peer serves it (`fetch`).
///
/// - A served hash that differs from the required one is always [`SnapSyncError::RequiredBlock`]
///   (fatal, not a peer fault): it is never downgraded to a warning.
/// - A height below the lowest header of the run that no peer serves (a snap-synced peer keeps no
///   headers below its own pivot; Apothem's 83665617 is about 2.5M blocks below a current tip) is
///   vouched for, in this order, by:
///   1. a built-in checkpoint ([`checkpoint_for`]) read above it on the canonical chain: in the
///      run, its header there must be the checkpoint; below the run, the source (or a peer whose
///      header at the run's low end is the source's) must serve the checkpoint's hash at its
///      height. Another hash there is [`SnapSyncError::RequiredBlock`]. This is the same check a
///      served required block gets, at a height that snap-synced peers still hold;
///   2. at least one other distinct node id that confirms the source's header at the run's low end,
///      asked at once and then again for a short wait (`Ask::Wait`), as geth skips a peer that has
///      not reached the height.
///
///   The anchor does not separate Apothem's post-reset chain from the abandoned branch: the
///   masternode set is read from the switch header the source sent (`verify_anchor`,
///   `xone-sync/src/bootstrap/anchor.rs:214`, `:297`), whose pin is a vote of the connected peers (`witness`,
///   `tally`) unless the operator gives `--snap.pins`, the genesis hash and V2 switch block (56,828,700) are the same on both branches
///   (83,665,617 is above the switch), and the total difficulty of the pivot is only logged.
///   The one fixed hash that tells the branches apart is the required block (or a checkpoint
///   above it). With neither, nothing else vouches for the source: that is
///   [`SnapSyncError::RequiredMissing`] (a peer fault, retried with another source).
/// - A height inside the run's window that the run lacks is also [`SnapSyncError::RequiredMissing`].
fn check_required_run_with(
    required: &[(u64, B256)],
    checkpoints: Checkpoints<'_>,
    top: u64,
    headers: &BTreeMap<u64, Header>,
    mut fetch: impl FnMut(u64, Ask) -> R<Served>,
) -> R<()> {
    // the lowest header of the run: heights below it are outside the window
    let lo = headers.keys().next().copied().unwrap_or(1);
    for &(n, want) in required.iter().filter(|(n, _)| *n <= top) {
        let got = match headers.get(&n) {
            Some(h) => h.hash(),
            None => match fetch(n, Ask::Once)? {
                Served::Hash(x) => x,
                Served::Unserved { agree } if n < lo => {
                    if let Some(c) = checkpoint_for(checkpoints, (n, want), lo, top) {
                        let at_c = match headers.get(&c.0) {
                            Some(h) => Some((h.hash(), "in the downloaded headers")),
                            None => match fetch(c.0, Ask::Once)? {
                                Served::Hash(x) => Some((x, "as served below them")),
                                Served::Unserved { .. } => None,
                            },
                        };
                        if let Some((x, how)) = at_c {
                            xone_chainspec::check_required(&[c], c.0, x)?;
                            eprintln!(
                                "snap: required block {n} is below the downloaded headers ({lo}..={top}) and no peer serves it; \
                                 the source's chain holds built-in checkpoint {} {} {how}, read above it on the canonical chain",
                                c.0, c.1
                            );
                            continue;
                        }
                    }
                    let agree = match agree {
                        0 => match fetch(n, Ask::Wait)? {
                            Served::Hash(x) => {
                                xone_chainspec::check_required(&[(n, want)], n, x)?;
                                continue;
                            }
                            Served::Unserved { agree } => agree,
                        },
                        a => a,
                    };
                    if agree == 0 {
                        return Err(SnapSyncError::RequiredMissing {
                            number: n,
                            why: "no peer serves it, no built-in checkpoint above it is on the source's chain, and no second peer confirms the source's chain",
                        });
                    }
                    eprintln!(
                        "snap: required block {n} is below the downloaded headers ({lo}..={top}) and no peer serves it; \
                         not checked ({agree} other peer(s) confirm the source's header at {lo}; a hash that a peer serves at {n} is still refused)"
                    );
                    continue;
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
///
/// The votes of one wait are kept: a peer that answered and then dropped (Apothem bootnodes
/// reset sessions every few seconds) still counts, a peer that dials back is not asked again,
/// and a network group still votes once per hash across the rounds ([`votes_into`]).
fn witness(d: &mut Drv<'_>, number: u64, hash: B256) -> R<(Vec<(u64, B256)>, String)> {
    // peers that connect late (the wait for the first snap peer returns as soon as two are there,
    // and one may be a stranger) get a minute to join the vote
    let give_up = Instant::now() + PEER_WAIT / 2;
    let mut asked: HashSet<PeerId> = HashSet::new();
    let mut groups: HashSet<(String, B256)> = HashSet::new();
    let mut votes: Vec<(String, B256)> = Vec::new();
    loop {
        // every peer not yet heard is asked at once: a vote costs one round trip, not one per peer
        let ids: Vec<PeerId> = d
            .known
            .keys()
            .copied()
            .filter(|p| !asked.contains(p))
            .collect();
        let answers = d.header_of_all(&ids, number)?;
        asked.extend(answers.iter().map(|(p, _)| *p));
        let fresh = votes_into(&d.peers.snapshot(), answers, &mut groups);
        votes.extend(fresh);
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
    votes_into(peers, answers, &mut HashSet::new())
}

/// [`votes_of`] across the rounds of one vote: `groups` holds the (network group, hash) pairs
/// that already voted in earlier rounds, so a group that votes again, under another node id or
/// after a reconnect, adds nothing.
fn votes_into(
    peers: &[PeerSnapshot],
    answers: Vec<(PeerId, B256)>,
    groups: &mut HashSet<(String, B256)>,
) -> Vec<(String, B256)> {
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
/// execute-from-pivot+1 path in place. Full body and receipt checks stay. A pivot state of more
/// than [`LiveState::MAX_ROWS`] accounts plus slots (`state_rows`) is not loaded: the path holds
/// and re-roots the whole state per block, so a large state is left to ordinary execution.
fn apply_bal_catchup(
    d: &mut Drv<'_>,
    cfg: &Config,
    spec: &ChainSpec,
    store: &mut store::NodeStore,
    parent0: &Header,
    catchup: &[Header],
    state_rows: u64,
) -> Result<u64, SnapSyncError> {
    if catchup.is_empty() {
        return Ok(0);
    }
    if catchup[0].block_access_list_hash.is_none() {
        return Ok(0);
    }
    if !LiveState::fits(state_rows) {
        eprintln!(
            "snap: BAL catch-up skipped (the pivot state has {} rows, above the {} the path holds in memory); ordinary execution from {}",
            if state_rows == u64::MAX { "stored".to_string() } else { state_rows.to_string() },
            LiveState::MAX_ROWS,
            parent0.number + 1
        );
        return Ok(0);
    }
    // the BAL catch-up reads from the first --snap.gap-rpc source
    let url = match cfg
        .sync
        .snap_gap_rpc
        .as_deref()
        .and_then(|v| gaprpc::urls(v).first().copied())
    {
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
        let diff = match try_apply_bal_block(
            &parent,
            &header,
            &raw,
            &mut state,
            max_code_len(spec, &header),
        ) {
            Ok(d) => d,
            Err(BalRefuse::Prefork) => break,
            Err(e) => {
                eprintln!("snap: BAL catch-up refused at {}: {e}", header.number);
                break;
            }
        };
        store
            .put_codes(state.take_new_codes())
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

    proptest::proptest! {
        #[test]
        fn gap_blocks_past_the_xone_window_are_not_asked_of_xone_peers(
            gap in 0..=u64::MAX - 4_096,
            available_age in 0u64..=416,
            reserved_age in 417u64..=448,
            stale_age in 449u64..=4_096,
        ) {
            proptest::prop_assert!(in_xone_window(gap + available_age, gap));
            proptest::prop_assert!(!in_xone_window(gap + reserved_age, gap));
            proptest::prop_assert!(!in_xone_window(gap + stale_age, gap));
            proptest::prop_assert!(in_xone_window(gap + 416, gap));
            proptest::prop_assert!(!in_xone_window(gap + 417, gap));
        }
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

    proptest::proptest! {
        /// Generated Statuses: `honest` peers at heads above the pivot report the true td, `liars`
        /// peers all report one forged value. At least two honest peers outnumbering (or tying)
        /// the liars give the true td; fewer than two honest peers with the liars no more than
        /// one agreeing pair give nothing but the forged agreement, never a lone Status.
        #[test]
        fn the_pivot_td_follows_the_agreeing_majority_never_one_status(
            honest in 0usize..6,
            liars in 0usize..6,
            base in 0u64..1_000,
            lie in 1u64..1_000,
        ) {
            let headers: BTreeMap<u64, Header> = (10..=20)
                .map(|n| (n, Header { number: n, difficulty: U256::from(1), ..Default::default() }))
                .collect();
            let hash = |n: u64| headers[&n].hash();
            // the true td at the pivot 15 is `base + 15`; a head n reports `base + n`
            let mut statuses: Vec<(B256, u64)> =
                (0..honest).map(|i| { let n = 16 + (i as u64 % 5); (hash(n), base + n) }).collect();
            let forged = base + 15 + lie;
            statuses.extend((0..liars).map(|_| (hash(20), forged + 5)));
            let got = pivot_td(&headers, statuses, 15);
            let truth = U256::from(base + 15);
            if honest >= 2 && honest >= liars {
                proptest::prop_assert_eq!(got, truth);
            } else if honest >= 2 && liars > honest {
                proptest::prop_assert_eq!(got, U256::from(forged));
            } else if liars >= 2 {
                proptest::prop_assert_eq!(got, U256::from(forged));
            } else {
                proptest::prop_assert_eq!(got, U256::ZERO, "one Status never sets the td");
            }
        }
    }

    proptest::proptest! {
        /// A scripted fake peer serves a linked chain of `len` headers after the start, in batches.
        /// The walk makes a bounded number of requests for any chain length and any age: it gives
        /// the tip when the chain ends within the cap and a fault on the peer past it.
        #[test]
        fn the_pivot_walk_asks_a_bounded_number_of_times_for_any_peer_chain(
            len in 0u64..6_000,
            endless in proptest::prelude::any::<bool>(),
            age in 0u64..3_000,
        ) {
            let src = PeerId::repeat_byte(5);
            let start = Header::default();
            let cap = advance_cap(Duration::from_secs(age));
            let mut last = start.clone();
            let mut asked = 0u64;
            let r = advance(src, start.clone(), cap, |n| {
                asked += 1;
                assert!(asked <= cap / HEADERS + 3, "the walk does not end");
                let tip = if endless { u64::MAX } else { len };
                let mut out = Vec::new();
                for k in n..(n + HEADERS).min(tip.saturating_add(1)) {
                    let x = Header { number: k, parent_hash: last.hash(), ..Header::default() };
                    last = x.clone();
                    out.push(x);
                }
                Ok(out)
            });
            proptest::prop_assert!(asked <= cap / HEADERS + 3, "{asked} requests for cap {cap}");
            if endless || len > cap {
                proptest::prop_assert!(matches!(r, Err(SnapSyncError::Peer { .. })), "{r:?}");
            } else {
                let (tip, hash) = r.unwrap();
                proptest::prop_assert_eq!((tip.number, hash), (len, tip.hash()));
            }
        }
    }

    proptest::proptest! {
        /// Any receipts answer from a fake peer: a flagged cut drops exactly the last list and
        /// keeps the lists before it in order; an unflagged answer is kept whole.
        #[test]
        fn a_receipts_answer_loses_only_its_last_list_and_only_when_cut(
            lists in proptest::collection::vec(proptest::prelude::any::<Vec<u8>>(), 0..16),
            cut in proptest::prelude::any::<bool>(),
        ) {
            let raw: Vec<Raw> = lists.into_iter().map(|b| Raw(Bytes::from(b))).collect();
            let got = whole_receipts(raw.clone(), cut);
            let keep = if cut { raw.len().saturating_sub(1) } else { raw.len() };
            proptest::prop_assert_eq!(&got[..], &raw[..keep]);
        }
    }

    proptest::proptest! {
        /// A proof fault dump of any answer is a prefix of the full Debug text, never over the cap,
        /// and the formatting stops at the cap: it asks for at most cap / item size + 2 items.
        #[test]
        fn a_proof_fault_dump_is_a_capped_prefix_and_formats_only_what_it_keeps(
            items in 0usize..5_000,
            max in 0usize..2_000,
            words in proptest::collection::vec("[a-zé]{0,12}", 0..40),
        ) {
            struct Count<'a>(&'a std::cell::Cell<usize>);
            impl std::fmt::Debug for Count<'_> {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    self.0.set(self.0.get() + 1);
                    f.write_str("0123456789")
                }
            }
            let n = std::cell::Cell::new(0);
            let big: Vec<Count<'_>> = (0..items).map(|_| Count(&n)).collect();
            let out = debug_prefix(&big, max);
            proptest::prop_assert!(n.get() <= max / 10 + 2, "formatted {} of {items}", n.get());
            proptest::prop_assert_eq!(out.len(), max.min(format!("{big:?}").len()));
            let full = format!("{words:?}");
            let cut = debug_prefix(&words, max);
            proptest::prop_assert!(cut.len() <= max && full.starts_with(&cut));
        }
    }

    /// On XDC mainnet and Apothem the installed td is geth-XDC's accumulation from the pinned
    /// V2-switch value; peers that agree on another value do not change it.
    #[test]
    fn the_installed_td_on_a_pinned_network_ignores_the_statuses() {
        let headers: BTreeMap<u64, Header> = BTreeMap::new();
        let lie = [(B256::repeat_byte(1), u64::MAX - 1); 3];
        let main = xone_chainspec::mainnet();
        // geth-XDC's stored td at 80370001 (the vector of the pin)
        assert_eq!(
            installed_td(&main, &headers, lie, 80_370_001),
            U256::from(7_423_991_485u64)
        );
        assert_eq!(
            installed_td(&main, &headers, lie, 100_000_000),
            U256::from(7_423_991_484u64 + (100_000_000 - 80_370_000))
        );
        let apothem = xone_chainspec::apothem();
        assert_eq!(
            installed_td(&apothem, &headers, lie, 56_828_701),
            U256::from(313_165_936u64)
        );
        // another chain keeps the Status agreement rule
        let dev = xone_chainspec::devnet();
        assert_eq!(installed_td(&dev, &headers, lie, 15), U256::ZERO);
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
    fn pin_chain_is_refused_on_mainnet_only() {
        assert!(matches!(
            pin_chain_policy(50, true, false),
            Err(SnapSyncError::PinChainMainnet)
        ));
        assert!(pin_chain_policy(50, false, false).is_ok());
        assert!(pin_chain_policy(51, true, false).is_ok());
        // the built-in root walks on mainnet
        assert!(pin_chain_policy(50, true, true).is_ok());
    }

    /// Any root the release ships must be one `PinChain::new` accepts: above the V2 switch block
    /// (that block is a V1 header with no list).
    #[test]
    fn builtin_roots_are_above_the_v2_switch_block() {
        let switch = xone_chainspec::V2_SWITCH_TD[0].1;
        for (n, _) in BUILTIN_ROOTS_MAINNET {
            assert!(*n > switch, "root {n} <= V2 switch block {switch}");
        }
        // the shipped root is the first V2 block, whose parent is the V2 switch block
        assert_eq!(BUILTIN_ROOTS_MAINNET.len(), 1);
        assert_eq!(BUILTIN_ROOTS_MAINNET[0].0, switch + 1);
    }

    /// The RPC block object of a header fixture (`tests/bootstrap/`, the keys of
    /// `eth_getBlockByNumber(n, false)`) to a header, checked against the hash it names.
    fn rpc_header(line: &str) -> Header {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let get = |k: &str| v[k].clone();
        let de = |k: &str| serde_json::from_value(get(k)).unwrap();
        let qty = |k: &str| {
            let x: alloy_primitives::U64 = serde_json::from_value(get(k)).unwrap();
            x.to::<u64>()
        };
        let h = Header {
            parent_hash: de("parentHash"),
            uncle_hash: de("sha3Uncles"),
            coinbase: serde_json::from_value(get("miner")).unwrap(),
            state_root: de("stateRoot"),
            tx_root: de("transactionsRoot"),
            receipt_root: de("receiptsRoot"),
            bloom: serde_json::from_value(get("logsBloom")).unwrap(),
            difficulty: serde_json::from_value(get("difficulty")).unwrap(),
            number: qty("number"),
            gas_limit: qty("gasLimit"),
            gas_used: qty("gasUsed"),
            timestamp: qty("timestamp"),
            extra_data: serde_json::from_value(get("extraData")).unwrap(),
            mix_digest: de("mixHash"),
            nonce: xone_primitives::BlockNonce(serde_json::from_value(get("nonce")).unwrap()),
            validators: serde_json::from_value(get("validators")).unwrap(),
            validator: serde_json::from_value(get("validator")).unwrap(),
            penalties: serde_json::from_value(get("penalties")).unwrap(),
            base_fee: v
                .get("baseFeePerGas")
                .map(|x| serde_json::from_value(x.clone()).unwrap()),
            layout: xone_primitives::HeaderLayout::Xdc,
            ..Header::default()
        };
        assert_eq!(h.hash(), de("hash"), "block {}", h.number);
        h
    }

    /// The shipped root, as `--snap.builtin-root` starts the walk from it: `PinChain::new` accepts
    /// the real header of block 80,370,001 (read from public RPCs, `tests/bootstrap/README.md`)
    /// and refuses the V2 switch block 80,370,000 below it.
    #[test]
    fn pin_chain_accepts_the_real_builtin_root_header() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/bootstrap/mainnet-v2switch-80370000.jsonl"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let run: Vec<Header> = text.lines().map(rpc_header).collect();
        let spec = xone_chainspec::Network::Mainnet.spec();
        let root = BUILTIN_ROOTS_MAINNET[0];
        assert_eq!(run.last().map(|h| (h.number, h.hash())), Some(root));
        let c = xone_sync::bootstrap::PinChain::new(&spec, root, &run).unwrap();
        assert_eq!(c.switch(), root);
        assert_eq!(c.switches(), 0);
        let below = (run[0].number, run[0].hash());
        assert!(matches!(
            xone_sync::bootstrap::PinChain::new(&spec, below, &run[..1]),
            Err(AnchorError::NotEpochSwitch(80_370_000))
        ));
    }

    /// `--snap.builtin-root` is default off (default-on for chain 50 is the owner's): with the
    /// defaults mainnet still needs pins and refuses `--snap.pin-chain`.
    #[test]
    fn builtin_root_is_default_off() {
        let cfg = Config::default();
        assert!(!cfg.sync.snap_builtin_root);
        assert!(!builtin_root_on(&cfg, 50));
        assert!(matches!(
            pin_policy(
                50,
                false,
                effective_pins(&cfg, 50).unwrap().map(|p| p.len())
            ),
            Err(SnapSyncError::PinsRequired)
        ));
        assert!(matches!(
            pin_chain_policy(50, true, builtin_root_on(&cfg, 50)),
            Err(SnapSyncError::PinChainMainnet)
        ));
    }

    /// The start log and `snap-pivot.txt` carry the pin line: it names the epochs walked.
    #[test]
    fn the_pin_line_names_the_epochs_walked() {
        let w = Walked {
            pin: BUILTIN_ROOTS_MAINNET[0],
            epochs: 19_023,
        };
        let l = walked_source(&w, "built-in mainnet root");
        assert!(l.starts_with("pin 80370001 0x5a70"), "{l}");
        assert!(l.ends_with("; epochs walked: 19023"), "{l}");
        let l = chained_source((97_695_855, B256::ZERO), 3);
        assert!(l.ends_with("; epochs walked: 3"), "{l}");
    }

    /// The label that the walk path also uses names the built-in root, not the pins file.
    #[test]
    fn pins_label_names_the_builtin_root() {
        let mut cfg = Config::default();
        cfg.sync.snap_builtin_root = true;
        let l = pins_label(&cfg, 50, BUILTIN_ROOTS_MAINNET);
        assert!(l.contains("built-in mainnet root 80370001"), "{l}");
        assert_eq!(
            pins_label(&cfg, 50, &[(1, B256::ZERO)]),
            "operator pins file"
        );
    }

    /// `--snap.builtin-root`: on mainnet with no pins entry the built-in root is the pin (so
    /// `pin_policy` passes); a pins file overrides it; off, or on another chain, nothing changes; a
    /// release with no root refuses with a typed error.
    #[test]
    fn builtin_root_feeds_the_pins_on_mainnet() {
        let root = (80_372_700u64, B256::repeat_byte(7));
        let mut cfg = Config::default();
        // off: as before
        assert!(effective_pins_from(&cfg, 50, &[root]).unwrap().is_none());
        assert!(matches!(
            pin_policy(
                50,
                false,
                effective_pins_from(&cfg, 50, &[root])
                    .unwrap()
                    .map(|p| p.len())
            ),
            Err(SnapSyncError::PinsRequired)
        ));
        cfg.sync.snap_builtin_root = true;
        // on: the root is the pin
        let got = effective_pins_from(&cfg, 50, &[root]).unwrap();
        assert_eq!(got, Some(vec![root]));
        assert!(matches!(
            pin_policy(50, false, got.map(|p| p.len())),
            Ok(None)
        ));
        // another chain keeps its own rule
        assert!(effective_pins_from(&cfg, 51, &[root]).unwrap().is_none());
        // no root in the release
        assert!(matches!(
            effective_pins_from(&cfg, 50, &[]),
            Err(SnapSyncError::NoBuiltinRoot(50))
        ));
        // the release ships a root
        assert_eq!(
            effective_pins(&cfg, 50).unwrap().unwrap(),
            BUILTIN_ROOTS_MAINNET.to_vec()
        );
        // a pins file with entries overrides the built-in root
        let dir = std::env::temp_dir().join(format!("xone-builtin-root-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pins");
        std::fs::write(&file, format!("12 {}\n", B256::repeat_byte(1))).unwrap();
        cfg.sync.snap_pins = Some(file);
        let got = effective_pins_from(&cfg, 50, &[root]).unwrap().unwrap();
        assert_eq!(got, vec![(12, B256::repeat_byte(1))]);
        let _ = std::fs::remove_dir_all(&dir);
    }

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

    proptest::proptest! {
        #[test]
        fn mainnet_pin_policy_counts_entries_instead_of_lines(
            comments in proptest::collection::vec("[a-z \t]{0,48}", 0..12),
            number in proptest::prelude::any::<u64>(),
            hash in proptest::prelude::any::<[u8; 32]>(),
        ) {
            let mut text = String::new();
            for comment in comments {
                text.push_str("  # ");
                text.push_str(&comment);
                text.push_str("\n\t\n");
            }
            let empty = parse_pins(&text).unwrap();
            proptest::prop_assert!(matches!(
                pin_policy(50, false, Some(empty.len())),
                Err(SnapSyncError::PinsEmpty)
            ));
            let hash = B256::from(hash);
            text.push_str(&format!("{number} {hash:#x}\n"));
            let populated = parse_pins(&text).unwrap();
            proptest::prop_assert_eq!(&populated, &[(number, hash)]);
            proptest::prop_assert!(matches!(pin_policy(50, false, Some(populated.len())), Ok(None)));
        }
    }

    proptest::proptest! {
        /// A pins file is good for one epoch; the state download re-pivots into later ones. Each pivot
        /// reads the file again. A refresh that names only a later epoch keeps a held pin whose number
        /// the file no longer lists, so a pivot still in the earlier epoch stays pinned. A file that is
        /// bad at that moment keeps the pins already held.
        #[test]
        fn a_repivot_reads_the_pins_file_again_and_a_bad_file_keeps_the_held_pins(
            first in 0..(u64::MAX - 10_000),
            distance in 1..=10_000u64,
            first_hash in proptest::prelude::any::<[u8; 32]>(),
            second_hash in proptest::prelude::any::<[u8; 32]>(),
        ) {
            let dir = std::env::temp_dir().join(format!("xone-repin-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("pins.txt");
            let e1 = (first, B256::from(first_hash));
            let e2 = (first + distance, B256::from(second_hash));
            let mut refreshed_hash = second_hash;
            refreshed_hash[0] ^= 1;
            let line = |p: (u64, B256)| format!("{} {:#x}\n", p.0, p.1);
            std::fs::write(&file, line(e1)).unwrap();
            let mut cfg = Config::default();
            cfg.sync.snap_pins = Some(file.clone());
            let held = read_pins(&cfg).unwrap().unwrap();
            proptest::prop_assert_eq!(held.as_slice(), &[e1]);
            // unchanged file: the same pins
            proptest::prop_assert_eq!(reread_pins(&cfg, &held), [e1]);
            // the operator refreshes the file for the next epoch: that pin is used, and the earlier
            // one is kept so a pivot still in that epoch is still pinned
            std::fs::write(&file, line(e2)).unwrap();
            let now = reread_pins(&cfg, &held);
            proptest::prop_assert_eq!(now.as_slice(), &[e2, e1]);
            // a later write of the same number replaces only that pin's hash
            let e2b = (e2.0, B256::from(refreshed_hash));
            std::fs::write(&file, line(e2b)).unwrap();
            let now = reread_pins(&cfg, &now);
            proptest::prop_assert_eq!(now.as_slice(), &[e2b, e1]);
            // a file with no entries, text that does not parse, or a file that is gone: the held pins stay
            std::fs::write(&file, "# being rewritten\n").unwrap();
            proptest::prop_assert_eq!(reread_pins(&cfg, &now), [e2b, e1]);
            std::fs::write(&file, "not a pin\n").unwrap();
            proptest::prop_assert_eq!(reread_pins(&cfg, &now), [e2b, e1]);
            std::fs::remove_file(&file).unwrap();
            proptest::prop_assert_eq!(reread_pins(&cfg, &now), [e2b, e1]);
            // no --snap.pins: nothing to read again
            proptest::prop_assert_eq!(reread_pins(&Config::default(), &now), [e2b, e1]);
            proptest::prop_assert!(reread_pins(&Config::default(), &[]).is_empty());
            std::fs::remove_dir(&dir).unwrap();
        }
    }

    proptest::proptest! {
        /// A pivot that moved past the newest pinned epoch, with a pins file that was not refreshed, is a
        /// clean stop with a message for the operator; once the file names the pivot's epoch-switch
        /// block, the same pivot is no longer refused for the pin. A pin of the right number with
        /// another hash does not count.
        #[test]
        fn a_pivot_past_the_pinned_epoch_stops_with_a_refresh_message_until_the_file_is_refreshed(
            epoch in 1..100_000u64,
            age in 1..900u64,
            hash in proptest::prelude::any::<[u8; 32]>(),
        ) {
            let dir = std::env::temp_dir().join(format!("xone-stale-pin-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("pins.txt");
            let spec = xone_chainspec::Network::Mainnet.spec();
            let old = (epoch * 900, B256::repeat_byte(1));
            let new = (old.0 + 900, B256::from(hash));
            let mut wrong_hash = hash;
            wrong_hash[0] ^= 1;
            let pivot = new.0 + age;
            let anchor = Anchor {
                version: xone_sync::bootstrap::FORMAT_VERSION,
                chain_id: spec.chain_id,
                genesis_hash: spec.genesis_hash,
                number: pivot,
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
            assert_eq!(e.exit_code(), 8);
            assert!(matches!(e, SnapSyncError::PinsStale { .. }));
            let text = e.to_string();
            for want in [
                "--snap.pins",
                &format!("pivot {pivot}"),
                &format!("epoch-switch block is {}", new.0),
                &format!("newest pin is block {}", old.0),
                "Refresh the file",
                "start again",
                "resumes from where it stopped",
            ] {
                assert!(text.contains(want), "{want}: {text}");
            }
            assert!(!is_peer_fault(&e));
            // the stop `pivot_once` returns on a NotPinned anchor: stale only when a file is in use
            assert!(matches!(
                not_pinned(anchor.number, new.0, true, &pins, true),
                SnapSyncError::PinsStale { .. }
            ));
            assert!(matches!(
                not_pinned(anchor.number, new.0, false, &[], true),
                SnapSyncError::Anchor(number, AnchorError::NotPinned) if number == pivot
            ));
            // without --state.disk the rows are not kept, and the text says so
            let mem = stale_pins(anchor.number, new.0, &pins, false).to_string();
            assert!(
                mem.contains("--state.disk is off") && !mem.contains("resumes from"),
                "{mem}"
            );
            // a pin of the right number and another hash does not cover it
            std::fs::write(&file, line((new.0, B256::from(wrong_hash)))).unwrap();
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
            client: None,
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

    /// Dialled peers, each on its own public /24.
    fn dialled(ids: impl IntoIterator<Item = PeerId>) -> Vec<PeerSnapshot> {
        ids.into_iter()
            .zip(1u8..)
            .map(|(id, i)| PeerSnapshot {
                id,
                name: String::new(),
                caps: Vec::new(),
                eth_version: 68,
                snap_version: 1,
                remote: Some(std::net::SocketAddr::from(([8, i, 8, 1], 30303))),
                inbound: false,
                trusted: false,
                r#static: false,
                asn: None,
                client: None,
            })
            .collect()
    }

    /// The required-block check is skipped only on the word of a peer that may vote in the
    /// pin tally. An inbound stranger, or a second id on a confirmer's host, does not count.
    #[test]
    fn an_inbound_or_same_host_peer_does_not_confirm_the_sources_chain() {
        let ours = B256::repeat_byte(1);
        let src = PeerId::repeat_byte(1);
        let (a, b) = (PeerId::repeat_byte(2), PeerId::repeat_byte(3));
        let answers = [(src, Some(ours), None), (a, Some(ours), None)];
        let mut peers = dialled([src, a, b]);
        peers[1].inbound = true;
        assert_eq!(agreeing(&peers, ours, src, &answers), 0);
        let stranger = |_| -> R<Served> {
            Ok(Served::Unserved {
                agree: agreeing(&peers, ours, src, &answers),
            })
        };
        let e = check_required_run(&[(5, B256::ZERO)], 20, &required_run(), stranger).unwrap_err();
        assert!(
            matches!(e, SnapSyncError::RequiredMissing { number: 5, .. }),
            "{e}"
        );
        // two dialled ids on one /24 are one confirmer; a peer we do not know is none
        let mut peers = dialled([src, a, b]);
        peers[2].remote = peers[1].remote;
        let both = [(a, Some(ours), None), (b, Some(ours), None)];
        assert_eq!(agreeing(&peers, ours, src, &both), 1);
        assert_eq!(agreeing(&dialled([src, a]), ours, src, &both), 1);
        // a second id on the source's own host is not an independent confirmer, even when the
        // source dialled us
        for inbound in [false, true] {
            let mut peers = dialled([src, a]);
            peers[1].remote = peers[0].remote;
            peers[0].inbound = inbound;
            assert_eq!(agreeing(&peers, ours, src, &answers), 0);
        }
    }

    /// A second id on the source's host does not confirm it once the source has left the
    /// peer snapshot; a source whose network group is unknown is confirmed by no one.
    #[test]
    fn a_same_host_id_does_not_confirm_a_source_that_dropped() {
        let ours = B256::repeat_byte(1);
        let (src, a) = (PeerId::repeat_byte(1), PeerId::repeat_byte(2));
        let answers = [(a, Some(ours), None)];
        let mut both = dialled([src, a]);
        both[1].remote = both[0].remote;
        assert_eq!(agreeing(&both, ours, src, &answers), 0);
        assert_eq!(agreeing(&both[1..], ours, src, &answers), 0);
    }

    /// The peers that confirm the source's chain are those whose header at the run's low end is
    /// the source's: a peer without it, or on another chain, does not count. The count is by
    /// distinct node id, not by connection or by the short log id.
    #[test]
    fn only_peers_with_the_sources_header_at_the_low_end_confirm_its_chain() {
        let peers = dialled((0..=9).map(PeerId::repeat_byte));
        let ours = B256::repeat_byte(1);
        let other = B256::repeat_byte(2);
        let src = PeerId::repeat_byte(9);
        let a = |b: u8, lo: Option<B256>| (PeerId::repeat_byte(b), lo, None);
        assert_eq!(agreeing(&peers, ours, src, &[]), 0);
        assert_eq!(
            agreeing(&peers, ours, src, &[a(1, None), a(2, Some(other))]),
            0,
            "no answer, or another chain"
        );
        assert_eq!(
            agreeing(
                &peers,
                ours,
                src,
                &[a(1, Some(ours)), a(2, Some(other)), a(3, Some(ours))]
            ),
            2
        );
        // the source's own node id never counts, even if it appears again among the answers
        assert_eq!(
            agreeing(&peers, ours, src, &[a(9, Some(ours)), a(1, Some(ours))]),
            1
        );
    }

    /// One other node that reconnects (the same node id, several entries) is one confirmer, not
    /// several. The source that reconnects (its own id under several entries) is no confirmer: with
    /// nothing else, a required height below the window that no peer serves is `RequiredMissing`.
    #[test]
    fn a_reconnecting_peer_is_one_confirmer_and_does_not_alone_confirm() {
        let peers = dialled((0..=9).map(PeerId::repeat_byte));
        let ours = B256::repeat_byte(1);
        let src = PeerId::repeat_byte(1);
        let same = PeerId::repeat_byte(2);
        // three connection entries of one node id, as a log can show after reconnects
        let answers = [
            (same, Some(ours), None),
            (same, Some(ours), None),
            (same, Some(ours), None),
        ];
        assert_eq!(agreeing(&peers, ours, src, &answers), 1);
        // a stale entry that still carries the source's own id is ignored
        let with_source = [
            (src, Some(ours), None),
            (same, Some(ours), None),
            (same, Some(ours), None),
        ];
        assert_eq!(agreeing(&peers, ours, src, &with_source), 1);
        let run = required_run();
        let only_source = [(src, Some(ours), None), (src, Some(ours), None)];
        assert_eq!(agreeing(&peers, ours, src, &only_source), 0);
        let alone = |_| -> R<Served> {
            Ok(Served::Unserved {
                agree: agreeing(&peers, ours, src, &only_source),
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
        assert_eq!(agreeing(&dialled([src, a, b]), ours, src, &answers), 2);
        // the same short log prefix on two node ids still counts as two (`short` is four bytes)
        let almost = {
            let mut x = [2u8; 64];
            x[5] = 1;
            PeerId::from(x)
        };
        assert_eq!(&short(&a)[..], &short(&almost)[..]);
        let peers = dialled([src, a, b, almost]);
        assert_ne!(a, almost);
        assert_eq!(
            agreeing(
                &peers,
                ours,
                src,
                &[(a, Some(ours), None), (almost, Some(ours), None)]
            ),
            2
        );
        let run = required_run();
        let two = |_| -> R<Served> {
            Ok(Served::Unserved {
                agree: agreeing(&peers, ours, src, &answers),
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
        let src = PeerId::repeat_byte(9);
        let peers = dialled([
            src,
            PeerId::repeat_byte(0),
            PeerId::repeat_byte(1),
            PeerId::repeat_byte(2),
        ]);
        // no peer answers, or only peers on another chain hold the block: nothing
        assert_eq!(pick_required(&peers, ours, src, &[]), None);
        assert_eq!(
            pick_required(&peers, ours, src, &[a(0, Some(other), Some(want))]),
            None
        );
        // a peer on our chain without the block is skipped; the next one answers
        let r = pick_required(
            &peers,
            ours,
            src,
            &[a(1, Some(ours), None), a(2, Some(ours), Some(want))],
        );
        assert_eq!(r, Some((PeerId::repeat_byte(2), want)));
        // a peer on our chain with another hash at the height is the answer (the check refuses it)
        let r = pick_required(&peers, ours, src, &[a(1, Some(ours), Some(wrong))]).unwrap();
        assert!(
            check_required_run(&[(5, want)], 20, &BTreeMap::new(), |_| Ok(Served::Hash(
                r.1
            )))
            .is_err()
        );
    }

    /// A hash at a required height below the run, served by one inbound id on the source's
    /// host, does not pass the check the vote rules refuse that id for.
    #[test]
    fn a_required_hash_below_the_run_needs_a_vetted_peer() {
        let run = required_run();
        let ours = run[&10].hash();
        let want = B256::repeat_byte(9);
        let (src, sybil) = (PeerId::repeat_byte(1), PeerId::repeat_byte(2));
        let mut peers = dialled([src, sybil]);
        peers[1].inbound = true;
        peers[1].remote = peers[0].remote;
        let answers = [(sybil, Some(ours), Some(want))];
        let served = |n| Ok(served_of(n, 10, ours, src, &peers, &answers));
        assert!(check_required_run(&[(5, want)], 20, &run, served).is_err());
        // the same answer from a dialled peer off the source's host is taken
        let peers = dialled([src, sybil]);
        let served = |n| Ok(served_of(n, 10, ours, src, &peers, &answers));
        assert!(check_required_run(&[(5, want)], 20, &run, served).is_ok());
    }

    /// A required block below the run that no connected peer serves and no second peer confirms
    /// at first (Apothem 83665617 with one bootnode up): the check asks again over a short wait,
    /// and a second distinct node id that confirms the source's chain then ends it. A peer that
    /// serves the height in the wait is checked like any served hash: a wrong one is fatal. With a
    /// confirmer at the first ask there is no wait.
    #[test]
    fn an_unserved_required_block_falls_back_to_a_second_peer_that_joins() {
        let run = required_run();
        let want = B256::repeat_byte(7);
        let wrong = B256::repeat_byte(8);
        let none = Checkpoints::default();
        let mut waited = 0u32;
        let joins = |_: u64, ask: Ask| -> R<Served> {
            Ok(match ask {
                Ask::Once => Served::Unserved { agree: 0 },
                Ask::Wait => {
                    waited += 1;
                    Served::Unserved { agree: 1 }
                }
            })
        };
        assert!(check_required_run_with(&[(5, want)], none, 20, &run, joins).is_ok());
        assert_eq!(waited, 1);
        let then = |x: B256| {
            move |_: u64, ask: Ask| -> R<Served> {
                Ok(match ask {
                    Ask::Once => Served::Unserved { agree: 0 },
                    Ask::Wait => Served::Hash(x),
                })
            }
        };
        assert!(check_required_run_with(&[(5, want)], none, 20, &run, then(want)).is_ok());
        let e = check_required_run_with(&[(5, want)], none, 20, &run, then(wrong)).unwrap_err();
        assert!(
            matches!(&e, SnapSyncError::RequiredBlock(m) if (m.number, m.got) == (5, wrong)),
            "{e}"
        );
        let at_once = |_: u64, ask: Ask| -> R<Served> {
            assert_eq!(ask, Ask::Once, "a confirmer at the first ask needs no wait");
            Ok(Served::Unserved { agree: 1 })
        };
        assert!(check_required_run_with(&[(5, want)], none, 20, &run, at_once).is_ok());
    }

    /// The source alone vouches for nothing: no peer serves the required height, none confirms
    /// the source's chain after the wait, and no built-in checkpoint above it is served. That is
    /// `RequiredMissing`, a retried peer fault. A checkpoint does not stand in for a required
    /// entry the operator replaced with another hash.
    #[test]
    fn a_single_peer_without_a_checkpoint_is_refused() {
        let run = required_run();
        let want = B256::repeat_byte(7);
        let cp = B256::repeat_byte(3);
        let alone = |_: u64, _: Ask| -> R<Served> { Ok(Served::Unserved { agree: 0 }) };
        let e = check_required_run_with(&[(5, want)], Checkpoints::default(), 20, &run, alone)
            .unwrap_err();
        assert!(
            matches!(e, SnapSyncError::RequiredMissing { number: 5, .. }),
            "{e}"
        );
        assert!(is_peer_fault(&e));
        // a checkpoint no peer serves either
        let cps = Checkpoints {
            at: &[(8, cp)],
            above: &[(5, want)],
        };
        let e = check_required_run_with(&[(5, want)], cps, 20, &run, alone).unwrap_err();
        assert!(
            matches!(e, SnapSyncError::RequiredMissing { number: 5, .. }),
            "{e}"
        );
        // the operator's own hash at 5: the checkpoint was not read above it, so it is not asked
        let other = B256::repeat_byte(6);
        let mut asked = Vec::new();
        let serves_cp = |n: u64, _: Ask| -> R<Served> {
            asked.push(n);
            Ok(if n == 8 {
                Served::Hash(cp)
            } else {
                Served::Unserved { agree: 0 }
            })
        };
        let e = check_required_run_with(&[(5, other)], cps, 20, &run, serves_cp).unwrap_err();
        assert!(
            matches!(e, SnapSyncError::RequiredMissing { number: 5, .. }),
            "{e}"
        );
        assert!(!asked.contains(&8), "{asked:?}");
    }

    /// A built-in checkpoint read above the required block stands in for it when no peer serves
    /// the required height: below the run, the hash served at the checkpoint's height must be
    /// the checkpoint's; inside the run, the run's header there must be. A match is accepted with
    /// no wait for a second peer; another hash is the fatal `RequiredBlock`, never a skip.
    #[test]
    fn a_checkpoint_match_is_accepted_and_a_mismatch_refused() {
        let run = required_run();
        let want = B256::repeat_byte(7);
        let cp = B256::repeat_byte(3);
        let wrong = B256::repeat_byte(4);
        let serving = |x: B256| {
            move |n: u64, ask: Ask| -> R<Served> {
                assert_eq!(ask, Ask::Once, "a checkpoint needs no wait");
                Ok(if n == 8 {
                    Served::Hash(x)
                } else {
                    Served::Unserved { agree: 0 }
                })
            }
        };
        let below = Checkpoints {
            at: &[(8, cp)],
            above: &[(5, want)],
        };
        assert!(check_required_run_with(&[(5, want)], below, 20, &run, serving(cp)).is_ok());
        let e = check_required_run_with(&[(5, want)], below, 20, &run, serving(wrong)).unwrap_err();
        assert!(
            matches!(&e, SnapSyncError::RequiredBlock(m) if (m.number, m.want, m.got) == (8, cp, wrong)),
            "{e}"
        );
        assert!(!is_peer_fault(&e));
        // inside the run: read from the linked headers, never asked
        let unasked = |n: u64, ask: Ask| -> R<Served> {
            assert!(n == 5 && ask == Ask::Once, "{n} {ask:?}");
            Ok(Served::Unserved { agree: 0 })
        };
        let in_run = [(15, run[&15].hash())];
        let inside = Checkpoints {
            at: &in_run,
            above: &[(5, want)],
        };
        assert!(check_required_run_with(&[(5, want)], inside, 20, &run, unasked).is_ok());
        let bad = Checkpoints {
            at: &[(15, wrong)],
            above: &[(5, want)],
        };
        let e = check_required_run_with(&[(5, want)], bad, 20, &run, unasked).unwrap_err();
        assert!(
            matches!(&e, SnapSyncError::RequiredBlock(m) if m.number == 15),
            "{e}"
        );
    }

    /// The checkpoint that stands in is the newest one above the required height and not above
    /// the head; one at or below the required height, above the head, or more than
    /// `CHECKPOINT_MAX_AGE` blocks below the run is not used.
    #[test]
    fn a_stale_or_misplaced_checkpoint_is_not_used() {
        let want = B256::repeat_byte(7);
        let (a, b, c) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
        );
        fn cps<'a>(at: &'a [(u64, B256)], above: &'a [(u64, B256)]) -> Checkpoints<'a> {
            Checkpoints { at, above }
        }
        let above = [(5, want)];
        let at = [(3, a), (6, a), (8, b), (25, c)];
        assert_eq!(
            checkpoint_for(cps(&at, &above), (5, want), 10, 20),
            Some((8, b))
        );
        let below = cps(&at[..1], &above);
        assert_eq!(checkpoint_for(below, (5, want), 10, 20), None, "below");
        let high = cps(&at[3..], &above);
        assert_eq!(
            checkpoint_for(high, (5, want), 10, 20),
            None,
            "above the head"
        );
        assert_eq!(
            checkpoint_for(cps(&at, &above), (5, B256::ZERO), 10, 20),
            None,
            "not read above this entry"
        );
        let lo = 8 + CHECKPOINT_MAX_AGE;
        assert_eq!(
            checkpoint_for(cps(&at, &above), (5, want), lo, lo + 10),
            Some((25, c))
        );
        let at8 = cps(&at[..3], &above);
        assert_eq!(checkpoint_for(at8, (5, want), lo, lo + 10), Some((8, b)));
        assert_eq!(
            checkpoint_for(at8, (5, want), lo + 1, lo + 10),
            None,
            "stale"
        );
    }

    /// The switch vote keeps the votes of one wait: a peer that answered and then dropped still
    /// counts with one that connects later, and a second id in the first peer's network group adds
    /// nothing in a later round.
    #[test]
    fn a_switch_vote_counts_a_peer_that_answered_before_it_dropped() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let peer = |i: u8, ip: [u8; 4]| PeerSnapshot {
            id: PeerId::from([i; 64]),
            name: String::new(),
            caps: Vec::new(),
            eth_version: 68,
            snap_version: 1,
            remote: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), 30303)),
            inbound: false,
            trusted: false,
            r#static: false,
            asn: None,
            client: None,
        };
        let h = B256::repeat_byte(5);
        let ans = |i: u8| vec![(PeerId::from([i; 64]), h)];
        let mut groups = HashSet::new();
        let mut votes = votes_into(&[peer(1, [8, 8, 8, 1])], ans(1), &mut groups);
        assert!(matches!(
            tally(900, h, &votes),
            Err(SnapSyncError::Witnesses { have: 1, .. })
        ));
        // peer 1 has dropped; peer 3 shares its /24 and peer 2 is on another network
        let now = [peer(3, [8, 8, 8, 3]), peer(2, [9, 9, 9, 2])];
        assert!(votes_into(&now, ans(3), &mut groups).is_empty());
        votes.extend(votes_into(&now, ans(2), &mut groups));
        assert_eq!(tally(900, h, &votes).unwrap().len(), 2);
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
        let mut told = Told::default();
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
            |_, e, left| lines.extend(no_pivot_line(&mut told, e, left, Instant::now())),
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

    /// Two faults that alternate (a flapping peer, then another) are each said once, not on
    /// every turn.
    #[test]
    fn alternating_pivot_faults_are_each_said_once() {
        let mut lines = vec![];
        let mut told = Told::default();
        let mut tries = 0u32;
        let r = retry_on_peer_fault_saying(
            &mut (),
            Duration::from_secs(600),
            |_| {
                tries += 1;
                if tries > 8 {
                    return Ok(tries);
                }
                let id = PeerId::repeat_byte(if tries.is_multiple_of(2) { 1 } else { 2 });
                Err(bad(&id, "eth request timed out"))
            },
            |_, _| {},
            |_| Ok(()),
            |_, e, left| lines.extend(no_pivot_line(&mut told, e, left, Instant::now())),
        );
        assert_eq!(r.unwrap(), 9);
        assert_eq!(lines.len(), 2, "{lines:?}");
    }

    /// With --snap.fallback-full-after, a hint may end the wait without a snap/1 peer: the
    /// FallbackFull error ends it at once, it maps to exit 9 where it cannot switch, and the exit-9
    /// advice names both ways out.
    #[test]
    fn a_hint_can_end_the_snap_peer_wait_for_full_sync() {
        let mut tries = 0u32;
        let mut hints = 0u32;
        let e = until_snap_peer_ending(
            &mut (),
            |_| -> R<()> {
                tries += 1;
                Err(SnapSyncError::NoSnap(PEER_WAIT))
            },
            |_, e| {
                hints += 1;
                if hints == 3 {
                    Err(SnapSyncError::FallbackFull(e.to_string()))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        assert!(matches!(e, SnapSyncError::FallbackFull(_)), "{e}");
        assert_eq!((tries, hints), (3, 3));
        assert_eq!(e.exit_code(), NO_PEER_EXIT_CODE);
        assert!(
            NO_PEER_ADVICE.contains("--syncmode full")
                && NO_PEER_ADVICE.contains("--snap.fallback-full-after"),
            "{NO_PEER_ADVICE}"
        );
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

    /// A fresh pivot cleared every fault, so the source pick (fewest faults, then the
    /// lowest id) went back to a peer that always times out on each cycle. Two peers, the lower
    /// id always timing out: after its first timeout it is not the source again across pivots
    /// until it answers; "no data" faults still clear at a pivot.
    #[test]
    fn a_peer_that_times_out_stays_behind_after_a_repivot() {
        let (flaky, good) = (PeerId::repeat_byte(0x01), PeerId::repeat_byte(0x02));
        let pick = |f: &Faults| {
            *[flaky, good]
                .iter()
                .min_by_key(|p| (f.get(p), **p))
                .unwrap()
        };
        let mut f = Faults::default();
        let mut flaky_picks = 0;
        for _ in 0..10 {
            f.repivot();
            let src = pick(&f);
            if src == flaky {
                flaky_picks += 1;
                f.timed_out(&flaky);
            } else {
                f.answered(&good);
            }
        }
        assert_eq!(
            flaky_picks, 1,
            "the timing-out peer was the source again after a pivot"
        );
        // a "no data" fault of the serving peer clears at the next pivot
        f.fault(&good);
        f.repivot();
        assert_eq!((f.get(&good), pick(&f)), (0, good));
        // a peer that answers is forgiven at the next pivot
        f.answered(&flaky);
        f.repivot();
        assert_eq!(f.get(&flaky), 0);
    }

    /// The only snap/1 peer could not serve the pivot state and was picked again after the
    /// 300 s cooldown, in a restart loop. It now stays out for [`NO_STATE_COOLDOWN`], and the
    /// pivot wait that ends on it exits with its own status.
    #[test]
    fn a_peer_without_the_pivot_state_stays_excluded_and_the_exit_has_its_own_code() {
        let (only, other) = (PeerId::repeat_byte(0xf0), PeerId::repeat_byte(0x11));
        let t = Instant::now();
        let e = SnapSyncError::PivotState {
            peer: only,
            why: "the walk back failed".into(),
        };
        let mut c = PivotCool::default();
        c.ask(Some(only)).unwrap();
        assert_eq!(c.fault(&e, t), Some(only));
        assert!(c.cooling(&only, t + PIVOT_COOLDOWN * 2));
        assert!(!c.cooling(&only, t + NO_STATE_COOLDOWN));
        assert!(!c.cooling(&other, t));
        assert!(is_peer_fault(&e));
        assert_eq!(e.exit_code(), 1);
        assert_eq!(
            SnapSyncError::NoUsableSource("x".into()).exit_code(),
            NO_SOURCE_EXIT_CODE
        );
        assert_eq!(SnapSyncError::Io("x".into()).exit_code(), 1);
    }

    /// A plain fault after a no-state fault does not cut the [`NO_STATE_COOLDOWN`] exclusion
    /// to [`PIVOT_COOLDOWN`], and the peer still counts as one that lacks the state.
    #[test]
    fn a_later_plain_fault_keeps_the_no_state_exclusion() {
        let p = PeerId::repeat_byte(0xf0);
        let t = Instant::now();
        let mut c = PivotCool::default();
        c.ask(Some(p)).unwrap();
        c.fault(
            &SnapSyncError::PivotState {
                peer: p,
                why: "no state".into(),
            },
            t,
        );
        c.fault(
            &SnapSyncError::Peer {
                peer: p,
                why: "window body timeout".into(),
            },
            t + Duration::from_secs(1),
        );
        assert!(
            c.cooling(&p, t + PIVOT_COOLDOWN * 2),
            "the no-state exclusion was cut to the plain cooldown"
        );
        assert!(c.all_stateless(), "the stateless flag was lost");
    }

    /// Only an empty answer for the pivot root is "no pivot state"; the typed error of the
    /// real account read says which, not its text.
    #[test]
    fn walk_back_failures_are_classed() {
        let no_state = pivot_account_err(SyncError::Unavailable);
        assert!(matches!(no_state, ReplayErr::NoState(_)), "{no_state}");
        assert_eq!(
            no_state.to_string(),
            format!("the 0x88 account at the pivot: {}", SyncError::Unavailable)
        );
        assert!(matches!(
            pivot_account_err(SyncError::Peer(PeerError::Timeout)),
            ReplayErr::Other(_)
        ));
    }

    /// A peer that left, a timeout or a failed proof is a plain fault, never exit 7.
    #[test]
    fn only_a_connected_peer_that_answered_empty_has_no_pivot_state() {
        let p = PeerId::repeat_byte(0xf0);
        let (empty, other) = (ReplayErr::NoState("e".into()), ReplayErr::Other("o".into()));
        let f = |known, r: &ReplayErr| walk_failure(known, r, &p, "w".into());
        assert!(matches!(f(true, &empty), SnapSyncError::PivotState { .. }));
        assert!(matches!(f(false, &empty), SnapSyncError::Peer { .. }));
        assert!(matches!(f(true, &other), SnapSyncError::Peer { .. }));
    }

    /// The pivot wait ends on its own code when every peer that failed lacks the pivot
    /// state, whatever fault came last; a plain peer fault in the mix too. That code is 9
    /// (retry), not 7 (a configured source is unusable).
    #[test]
    fn pivot_wait_that_a_peer_failed_ends_as_no_usable_source() {
        let (a, b) = (PeerId::repeat_byte(0xa1), PeerId::repeat_byte(0xb2));
        let run = |first: &dyn Fn() -> SnapSyncError, then: &dyn Fn() -> SnapSyncError| {
            let mut cool = PivotCool::default();
            let mut n = 0;
            pivot_tries(
                &mut cool,
                |c| c,
                |_, _| {},
                |c| {
                    n += 1;
                    c.begin();
                    // the second try asks no one when its fault is NoSnap (no snap peer left)
                    if n == 1 {
                        c.ask(Some(a))?;
                    }
                    Err::<(), _>(if n == 1 { first() } else { then() })
                },
                |_| {
                    std::thread::sleep(Duration::from_millis(20));
                    Ok(())
                },
            )
            .unwrap_err()
        };
        let state = || SnapSyncError::PivotState {
            peer: a,
            why: "x".into(),
        };
        // the last fault is a cooling-down NoSnap, not the stateless one
        let e = run(&state, &|| SnapSyncError::NoSnap(Duration::ZERO));
        assert_eq!(e.exit_code(), NO_PEER_EXIT_CODE, "{e}");
        assert!(e.to_string().contains("lacks the state"), "{e}");
        // another peer failed plainly: the give-up is exit 9 too, so a supervisor restarts it
        for e in [
            run(&state, &|| bad(&b, "timeout")),
            run(&|| bad(&b, "timeout"), &state),
        ] {
            assert_eq!(e.exit_code(), NO_PEER_EXIT_CODE, "{e}");
            assert!(e.to_string().contains("pivot wait"), "{e}");
        }
    }

    /// Harness: scripted snap/1 peers over the real pivot choice, cool-down and wait. Peer
    /// `a` ranks best but holds no state at the pivot root (it answers empty, as the mainnet snap/1
    /// peer did). Alone, it is asked once per wait, never again at the re-pivot, and the wait ends
    /// as `NoPivotPeer` (exit 9, a supervisor retries); with `b` joining, `b` replaces it.
    #[test]
    fn a_scripted_snap_peer_without_the_pivot_state_ends_in_no_usable_source_or_is_replaced() {
        let (a, b) = (PeerId::repeat_byte(0xf0), PeerId::repeat_byte(0x11));
        // one wait over the peers in `peers` (id, rank); `serves` is the set that holds the state
        let wait = |cool: &mut PivotCool, peers: &[(PeerId, u64)], serves: &[PeerId]| {
            let mut asked = Vec::new();
            let r = pivot_tries(
                &mut (cool, &mut asked),
                |c| &mut *c.0,
                |_, _| {},
                |c| {
                    let now = Instant::now();
                    let src = pivot_pick(peers.iter().map(|(p, r)| (*p, *r, c.0.cooling(p, now))));
                    let p = c.0.ask(src)?;
                    c.1.push(p);
                    if serves.contains(&p) {
                        Ok(p)
                    } else {
                        Err(SnapSyncError::PivotState {
                            peer: p,
                            why: "the peer has no data for the request".into(),
                        })
                    }
                },
                |_| {
                    std::thread::sleep(Duration::from_millis(20));
                    Ok(())
                },
            );
            (r, asked)
        };
        // only a: one ask, then the wait ends as no usable source
        let mut cool = PivotCool::default();
        let (r, asked) = wait(&mut cool, &[(a, 10)], &[]);
        let e = r.unwrap_err();
        assert_eq!(e.exit_code(), NO_PEER_EXIT_CODE, "{e}");
        assert_eq!(asked, vec![a], "the stateless peer was asked again");
        // the re-pivot (a new wait) does not ask it again either: no snap peer, no restart
        let (r, asked) = wait(&mut cool, &[(a, 10)], &[]);
        assert!(matches!(r, Err(SnapSyncError::NoSnap(_))), "{r:?}");
        assert!(asked.is_empty(), "{asked:?}");
        // b joins: it replaces a as the source
        let (r, asked) = wait(&mut cool, &[(a, 10), (b, 5)], &[b]);
        assert_eq!((r.unwrap(), asked), (b, vec![b]));
        // both present from the start: a is asked once, b serves
        let mut cool = PivotCool::default();
        let (r, asked) = wait(&mut cool, &[(a, 10), (b, 5)], &[b]);
        assert_eq!((r.unwrap(), asked), (b, vec![a, b]));
    }

    /// Refuse the start only when every named gap node is unusable and no peer is configured.
    #[test]
    fn unusable_gap_rpcs_without_a_configured_peer_refuse_the_start() {
        use GapRpc::*;
        assert!(gap_sources_hopeless(&[NoProof, Pruned, NoProof], false));
        assert!(!gap_sources_hopeless(&[NoProof, Pruned], true));
        assert!(!gap_sources_hopeless(&[NoProof, Usable], false));
        assert!(!gap_sources_hopeless(&[NoProof, Unknown], false));
        assert!(!gap_sources_hopeless(&[], false));
    }

    /// On mainnet the start-time probe never asked for `eth_getProof`: it ran only under the
    /// standby-pool rule, which mainnet's fork rows leave off, so a gateway without the method was
    /// kept with no line. Every V2 block reads the 0x88 pool of its gap block, so the probe runs on
    /// mainnet too: a scripted gap RPC answering -32601 gets `no eth_getProof` and is dropped, and
    /// with every URL unusable and no peer configured the start is refused (exit 7).
    #[test]
    fn a_mainnet_gap_rpc_without_eth_getproof_is_named_and_dropped() {
        use std::io::{Read, Write};
        // a local JSON-RPC node at a mainnet V2 head; `proof` answers `eth_getProof`
        fn node(proof: &'static str) -> String {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", l.local_addr().unwrap());
            std::thread::spawn(move || {
                for s in l.incoming() {
                    let mut s = s.unwrap();
                    let mut req = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !req.ends_with(b"}") {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    let body = if String::from_utf8_lossy(&req).contains("eth_getProof") {
                        proof
                    } else {
                        r#"{"jsonrpc":"2.0","id":1,"result":"0x5f5e100"}"#
                    };
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                }
            });
            url
        }
        const NO_PROOF: &str = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"the method eth_getProof does not exist/is not available"}}"#;
        const PROOF: &str = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
        let main = xone_chainspec::mainnet();
        let head = 100_000_000;
        // the cause: the standby-pool rule is off on mainnet, the gap pool rule is not
        assert!(!xone_sync::bootstrap::retention::pool_needed(
            main.xdpos.v2.as_ref(),
            head
        ));
        assert!(gap_pool_read_at(&main, head));
        assert!(gap_pool_read_at(&xone_chainspec::apothem(), 60_000_000));
        let switch = main.xdpos.v2.as_ref().unwrap().switch_block;
        assert!(!gap_pool_read_at(&main, switch));

        let dir = std::env::temp_dir().join(format!("xone-4796-preflight-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config {
            datadir: dir.clone(),
            ..Config::default()
        };
        cfg.p2p.bootnodes.clear();
        let run = |cfg: &Config| {
            let mut lines = Vec::new();
            let r = gap_rpc_preflight_to(cfg, &main, &mut |l| lines.push(l));
            (r, lines)
        };

        // one usable node and one without eth_getProof: the latter is named and dropped
        let (good, bad) = (node(PROOF), node(NO_PROOF));
        cfg.sync.snap_gap_rpc = Some(format!("{good},{bad}"));
        let (r, lines) = run(&cfg);
        assert_eq!(r.unwrap(), Some(Some(good.clone())), "{lines:?}");
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains(": usable,"), "{lines:?}");
        let host = gaprpc::host_of(&bad);
        assert!(
            lines[1].contains(&format!("{host}: no eth_getProof")) && lines[1].contains("-32601"),
            "{lines:?}"
        );

        // every node without eth_getProof and no peer configured: refused, exit 7
        let other = node(NO_PROOF);
        cfg.sync.snap_gap_rpc = Some(format!("{bad},{other}"));
        let (r, lines) = run(&cfg);
        let e = r.unwrap_err();
        assert!(matches!(e, SnapSyncError::NoUsableSource(_)), "{e}");
        assert_eq!(e.exit_code(), NO_SOURCE_EXIT_CODE);
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains(": no eth_getProof"))
                .count(),
            2,
            "{lines:?}"
        );

        // the same with a configured peer: not refused, both URLs dropped
        cfg.p2p.bootnodes = vec!["enode://00@127.0.0.1:30303".into()];
        assert_eq!(run(&cfg).0.unwrap(), Some(None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pivot_window_body_faults_exclude_only_the_peer_at_its_limit() {
        let first = PeerId::repeat_byte(1);
        let second = PeerId::repeat_byte(2);
        let mut faults = WindowBodyFaults::default();

        for count in 1..MAX_PEER_FAILURES {
            assert_eq!(faults.record(first), count);
            assert_eq!(faults.record(second), count);
            assert!(faults.eligible(&first));
            assert!(faults.eligible(&second));
        }

        assert_eq!(faults.record(first), MAX_PEER_FAILURES);
        assert_eq!(
            [first, second].iter().find(|p| faults.eligible(p)),
            Some(&second)
        );

        assert_eq!(faults.record(second), MAX_PEER_FAILURES);
        assert_eq!([first, second].iter().find(|p| faults.eligible(p)), None);
        assert!(WindowBodyFaults::default().eligible(&first));
    }

    /// Only a pivot whose epoch-switch block is above every pin stops with
    /// [`STALE_PINS_EXIT_CODE`]: the same file stops again on a restart. A pin of the same number
    /// with another hash may pass on another start with the same file, so it keeps status 1 and a
    /// supervisor restarts it. A pivot from a peer behind the newest pin never gets here
    /// ([`not_pinned`] makes it a fault of that peer).
    #[test]
    fn only_a_switch_above_every_pin_exits_with_the_stale_pins_code() {
        let pin = |n: u64| (n, B256::ZERO);
        for pins in [vec![pin(450)], vec![pin(450), pin(900)], vec![]] {
            let e = stale_pins(1_800, 1_350, &pins, true);
            assert_eq!(e.exit_code(), STALE_PINS_EXIT_CODE, "{e}");
            assert!(!e.to_string().contains("pin at or above"), "{e}");
        }
        for pins in [vec![pin(2_250)], vec![pin(450), pin(1_350)]] {
            let e = stale_pins(1_800, 1_350, &pins, true);
            assert_eq!(e.exit_code(), 1, "{e}");
            assert!(e.to_string().contains("pin at or above"), "{e}");
        }
    }

    /// A pivot peer behind the newest pin is a fault of that peer, not a stop. Two scripted
    /// snap/1 peers over the real pivot choice and cool-down: `a` ranks best but its pivot's switch
    /// (1350) is below the newest pin (2250), `b` is at the head (switch 2250, pinned). `a` is
    /// asked once and cools down, and the pivot comes from `b`. Alone, `a` ends the pivot wait with
    /// the restartable exit 9, not status 1 or 7.
    #[test]
    fn a_pivot_peer_behind_the_newest_pin_is_skipped_for_another() {
        let (a, b) = (PeerId::repeat_byte(0xa1), PeerId::repeat_byte(0xb2));
        let pins = [(900, B256::ZERO), (2_250, B256::ZERO)];
        // the switch of each peer's pivot: a lags behind the pins, b is at the head
        let switch = |p: &PeerId| if *p == a { 1_350 } else { 2_250 };
        let wait = |peers: &[(PeerId, u64)]| {
            let (mut cool, mut asked) = (PivotCool::default(), Vec::new());
            let r = pivot_tries(
                &mut (&mut cool, &mut asked),
                |c| &mut *c.0,
                |_, _| {},
                |c| {
                    let now = Instant::now();
                    let src = pivot_pick(peers.iter().map(|(p, r)| (*p, *r, c.0.cooling(p, now))));
                    let p = c.0.ask(src)?;
                    c.1.push(p);
                    let s = switch(&p);
                    if pins.iter().any(|q| q.0 == s) {
                        Ok(p)
                    } else {
                        Err(not_pinned(s + 64, s, true, &pins, true))
                    }
                },
                |_| {
                    std::thread::sleep(Duration::from_millis(20));
                    Ok(())
                },
            );
            (r, asked)
        };
        let (r, asked) = wait(&[(a, 10), (b, 9)]);
        assert_eq!((r.unwrap(), asked), (b, vec![a, b]));
        let (r, asked) = wait(&[(a, 10)]);
        let e = r.unwrap_err();
        assert_eq!(e.exit_code(), NO_PEER_EXIT_CODE, "{e}");
        assert!(e.to_string().contains("pivot wait"), "{e}");
        assert_eq!(
            asked,
            vec![a],
            "the lagging peer was asked again while cooling"
        );
        // a switch above every pin still stops with 8, and a pin of the switch's number with
        // another hash still stops with 1
        let e = not_pinned(2_314, 2_250, true, &[(1_350, B256::ZERO)], true);
        assert_eq!(e.exit_code(), STALE_PINS_EXIT_CODE, "{e}");
        let e = not_pinned(
            1_414,
            1_350,
            true,
            &[(1_350, B256::ZERO), (2_250, B256::ZERO)],
            true,
        );
        assert!(matches!(e, SnapSyncError::PinsStale { .. }), "{e}");
        assert_eq!(e.exit_code(), 1, "{e}");
    }

    /// A stop the operator asked for (SIGTERM, SIGINT) exits 0; the end of a pivot wait
    /// exits 9, which no shipped unit lists in `RestartPreventExitStatus`, so Restart=on-failure
    /// starts the node again; an unusable configured source keeps 7.
    #[test]
    fn only_an_operator_stop_exits_zero() {
        assert_eq!(SnapSyncError::Stopped.exit_code(), 0);
        assert_eq!(
            SnapSyncError::NoPivotPeer("x".into()).exit_code(),
            NO_PEER_EXIT_CODE
        );
        assert_eq!(
            SnapSyncError::NoUsableSource("x".into()).exit_code(),
            NO_SOURCE_EXIT_CODE
        );
        for unit in [
            include_str!("../../../../ops/xone@.service"),
            include_str!("../../../../ops/podman/xone.container"),
        ] {
            let prevent = unit
                .lines()
                .find_map(|l| l.strip_prefix("RestartPreventExitStatus="))
                .unwrap();
            assert!(prevent.split_whitespace().any(|c| c == "7"), "{prevent}");
            assert!(!prevent.split_whitespace().any(|c| c == "9"), "{prevent}");
        }
        assert_eq!(SnapSyncError::Io("x".into()).exit_code(), 1);
    }

    /// A peer whose chunks of the receipts below the window do not match their headers is left out
    /// of that fetch after [`MAX_PEER_FAILURES`] mismatches, and another snap peer serves the chunk:
    /// the fetch does not end on the sum of every peer's mismatches while an eligible peer is left.
    #[test]
    fn receipts_below_drop_a_mismatching_peer_and_end_only_without_another() {
        let good = PeerId::repeat_byte(9);
        let liars: Vec<PeerId> = (1..=3).map(PeerId::repeat_byte).collect();
        let headers: Vec<Header> = (1..=3)
            .map(|n| Header {
                number: n,
                ..Default::default()
            })
            .collect();
        let todo: Vec<&Header> = headers.iter().collect();
        // the peers and their faults; `Drv::pick_where` takes the fewest first, so the good peer,
        // with the most faults from before, is asked only when every liar is left out
        let mut peers: BTreeMap<PeerId, u32> = liars.iter().map(|p| (*p, 0)).collect();
        peers.insert(good, 100);
        let fault =
            |st: &mut BTreeMap<PeerId, u32>, src: &PeerId| *st.entry(*src).or_default() += 1;
        let pick = |st: &mut BTreeMap<PeerId, u32>, ok: &dyn Fn(&PeerId) -> bool| {
            st.iter()
                .filter(|(p, _)| ok(p))
                .min_by_key(|(p, f)| (**f, **p))
                .map(|(p, _)| *p)
        };
        let mut asked = Vec::new();
        let got = fetch_checked(
            &mut peers,
            &todo,
            liars[0],
            |_, src, chunk| {
                asked.push(src);
                Ok((src, chunk.iter().map(|h| h.number).collect::<Vec<_>>()))
            },
            |src, _, (from, numbers)| {
                if from == good {
                    Ok(numbers)
                } else {
                    Err(bad(&src, "receipts root mismatch"))
                }
            },
            fault,
            pick,
        )
        .unwrap();
        assert_eq!(got, vec![1, 2, 3]);
        let mismatches = liars.len() as u32 * MAX_PEER_FAILURES;
        assert!(mismatches > MAX_PEER_FAILURES);
        assert_eq!(asked.len() as u32, mismatches + 1, "{asked:?}");
        assert_eq!(asked.last(), Some(&good));

        // only liars: each is left out at its limit, then the fetch ends with the last mismatch
        let mut only: BTreeMap<PeerId, u32> = liars.iter().map(|p| (*p, 0)).collect();
        let mut tries = 0u32;
        let e = fetch_checked(
            &mut only,
            &todo,
            liars[0],
            |_, src, _| {
                tries += 1;
                Ok(src)
            },
            |src, _, _| -> R<Vec<u64>> { Err(bad(&src, "receipts root mismatch")) },
            fault,
            pick,
        )
        .unwrap_err();
        assert!(e.to_string().contains("receipts root mismatch"), "{e}");
        assert_eq!(tries, mismatches);

        // after a mismatch each chunk is picked again: the peer that served the first chunk
        // drops, and the next chunk goes to a peer still connected instead of ending the fetch
        let (a, b, liar) = (
            PeerId::repeat_byte(0x10),
            PeerId::repeat_byte(0x11),
            PeerId::repeat_byte(0x20),
        );
        let long: Vec<Header> = (1..=BODIES as u64 + 1)
            .map(|n| Header {
                number: n,
                ..Default::default()
            })
            .collect();
        let long: Vec<&Header> = long.iter().collect();
        let mut st: BTreeMap<PeerId, u32> = [(liar, 0), (a, 1), (b, 1)].into();
        let mut asked = Vec::new();
        let got = fetch_checked(
            &mut st,
            &long,
            liar,
            |st, src, chunk| {
                asked.push(src);
                if !st.contains_key(&src) {
                    return Err(bad(&src, "disconnected"));
                }
                if src == a {
                    st.remove(&a);
                }
                Ok((src, chunk.iter().map(|h| h.number).collect::<Vec<_>>()))
            },
            |src, _, (from, numbers)| {
                if from == liar {
                    Err(bad(&src, "receipts root mismatch"))
                } else {
                    Ok(numbers)
                }
            },
            fault,
            pick,
        )
        .unwrap();
        assert_eq!(got.len(), BODIES + 1);
        assert_eq!(asked, [liar, a, b]);
    }

    /// On Apothem a peer timed out on an eth request and dropped. The fault was looked
    /// up among the connected peers by its short id, missed, and cooled the pivot source: the one
    /// healthy peer was left alone for 300 s and the peer that never answers was asked on each
    /// reconnect. A fault now carries the full id and cools the peer it names in every order of
    /// timeout and drop; only a fault that names no peer cools the source the try asked.
    #[test]
    fn a_pivot_fault_cools_the_peer_it_names_after_it_drops() {
        let (src, flaky, later) = (
            PeerId::repeat_byte(0xdf),
            PeerId::repeat_byte(0xbd),
            PeerId::repeat_byte(0x10),
        );
        let t = Instant::now();
        let cases = [
            // timeout, then drop: Drv::eth returns the timeout while the peer is connected
            bad(&flaky, "eth request timed out"),
            // drop, then timeout: the Disconnected event came first, the request still ran out
            bad(&flaky, "eth request timed out"),
            // drop before the send: the session is gone and nothing was charged
            bad(&flaky, "send: unknown peer"),
        ];
        for e in cases {
            let mut c = PivotCool::default();
            c.ask(Some(src)).unwrap();
            assert_eq!(c.fault(&e, t), Some(flaky), "{e}");
            assert!(c.cooling(&flaky, t), "{e}");
            assert!(!c.cooling(&src, t), "{e}: the source must not cool");
            // the cooldown is by full id: a reconnect of the peer does not end it
            assert!(c.cooling(&flaky, t + PIVOT_COOLDOWN / 2), "{e}");
            assert!(!c.cooling(&flaky, t + PIVOT_COOLDOWN), "{e}");
        }
        // the message keeps the short id
        assert_eq!(
            bad(&flaky, "eth request timed out").to_string(),
            format!("peer {}: eth request timed out", short(&flaky))
        );
        // a fault that names no peer cools the source this try asked, even when a better peer
        // connected meanwhile (pivot_src would now pick `later`)
        let mut c = PivotCool::default();
        c.ask(Some(src)).unwrap();
        assert_eq!(c.fault(&SnapSyncError::V1(69_558_564), t), Some(src));
        assert!(c.cooling(&src, t) && !c.cooling(&later, t));
        // the source's own fault cools the source
        let mut c = PivotCool::default();
        c.ask(Some(src)).unwrap();
        assert_eq!(
            c.fault(&bad(&src, "no headers from 86257282"), t),
            Some(src)
        );
        // a peerless fault with no try recorded cools no one; one try is charged once
        let mut c = PivotCool::default();
        assert_eq!(c.fault(&SnapSyncError::V1(1), t), None);
        c.ask(Some(src)).unwrap();
        assert_eq!(c.fault(&SnapSyncError::V1(1), t), Some(src));
        assert_eq!(c.fault(&SnapSyncError::V1(1), t), None);
        // a try that succeeded leaves its source recorded; the next try starts without it, so a
        // fault before its own ask cools no one
        let mut c = PivotCool::default();
        c.ask(Some(src)).unwrap();
        c.begin();
        assert_eq!(c.fault(&SnapSyncError::NoSnap(Duration::ZERO), t), None);
        // no source to ask: NoSnap, and nothing recorded
        assert!(matches!(c.ask(None), Err(SnapSyncError::NoSnap(_))));
        assert_eq!(c.fault(&SnapSyncError::V1(1), t), None);
    }

    /// On Apothem peer bd71cdc8 connected 113 times in 5 minutes and each eth request to it
    /// timed out, and both the connect line and the full pivot hint were logged every time. One
    /// peer that reconnects N times prints one connect line, and N identical faults over two pivot
    /// waits print one hint; a fault naming another peer or another reason still prints.
    #[test]
    fn a_peer_that_reconnects_and_times_out_is_logged_once() {
        let (flaky, other) = (PeerId::repeat_byte(0xbd), PeerId::repeat_byte(0x59));
        let mut c = PivotCool::default();
        let n = 113;
        let printed = (0..n).filter(|_| c.joined(&flaky)).count();
        assert_eq!(printed, 1, "one connect line for {n} connects");
        assert!(c.joined(&other), "another peer's first connect prints");
        assert_eq!(
            c.rejoins(),
            format!(
                ". Reconnects not logged in this run: {} {}x.",
                short(&flaky),
                n - 1
            )
        );

        // N timeout faults of the same peer, over two pivot waits; each wait ends after N/2
        // faults (a stop), or at PIVOT_WAIT on a slow machine, with the same lines either way
        let mut lines: Vec<String> = vec![];
        let mut faults = 0;
        for w in 1..=2 {
            let _ = pivot_tries_saying(
                &mut c,
                |c| c,
                |_, _| {},
                |c| -> R<()> {
                    c.begin();
                    if faults == w * n / 2 {
                        return Err(SnapSyncError::Stopped);
                    }
                    faults += 1;
                    Err(bad(&flaky, "eth request timed out"))
                },
                |_| Ok(()),
                |l| lines.push(l.to_owned()),
            );
        }
        assert!(faults >= 2, "{faults}");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with(&format!(
            "no usable peer for a pivot (peer {}: eth request timed out); ",
            short(&flaky)
        )));
        assert!(lines[0].ends_with(&c.rejoins()), "{}", lines[0]);

        // the same fault again is due only after PIVOT_LOG, with its repeats; a new peer or a
        // new reason is due at once
        let t = Instant::now();
        let mut told = Told::default();
        let left = Duration::from_secs(60);
        let timeout = bad(&flaky, "eth request timed out");
        assert!(no_pivot_line(&mut told, &timeout, left, t).is_some());
        for i in 1..=n {
            let at = t + PIVOT_LOG * (i as u32) / (n as u32 + 1);
            assert_eq!(no_pivot_line(&mut told, &timeout, left, at), None, "{i}");
        }
        let again = no_pivot_line(&mut told, &timeout, left, t + PIVOT_LOG).unwrap();
        assert!(
            again.contains(&format!(
                "eth request timed out; {n} more time(s) since it was last logged)"
            )),
            "{again}"
        );
        assert_eq!(
            no_pivot_line(&mut told, &timeout, left, t + PIVOT_LOG),
            None
        );
        assert!(no_pivot_line(&mut told, &bad(&other, "eth request timed out"), left, t).is_some());
        assert!(no_pivot_line(&mut told, &bad(&flaky, "send: unknown peer"), left, t).is_some());
        // a peer that shares the short id is another peer
        let mut twin = flaky;
        twin[63] ^= 1;
        assert_eq!(short(&twin), short(&flaky));
        assert!(no_pivot_line(&mut told, &bad(&twin, "eth request timed out"), left, t).is_some());

        // past 64 lines, a line with repeats not yet reported keeps them
        let mut told = Told::default();
        told.due("kept", t);
        told.due("kept", t + PIVOT_LOG / 2);
        for i in 0..80 {
            told.due(&format!("other {i}"), t);
        }
        assert_eq!(told.due("kept", t + PIVOT_LOG * 2), Some(1));
    }

    /// The pivot tries of a window: a failed try charges and cools the source it asked, and a
    /// later try that fails before it asks anyone (no snap peer left) charges no one, even after
    /// a try that succeeded.
    #[test]
    fn pivot_tries_cool_the_source_a_failed_try_asked_and_no_stale_one() {
        #[derive(Default)]
        struct Fake {
            cool: PivotCool,
            charged: Vec<PeerId>,
            tries: usize,
        }
        let (a, b) = (PeerId::repeat_byte(0xa1), PeerId::repeat_byte(0xb2));
        let window = |f: &mut Fake, script: &[Option<PeerId>]| {
            let script = script.to_vec();
            f.tries = 0;
            pivot_tries(
                f,
                |f| &mut f.cool,
                |f, p| f.charged.push(*p),
                move |f| {
                    let step = script[f.tries];
                    f.tries += 1;
                    match step {
                        // a source asked, then a fault that names no peer
                        Some(p) if f.tries < script.len() => {
                            f.cool.ask(Some(p))?;
                            Err(SnapSyncError::V1(1))
                        }
                        // the last step: the pivot is served
                        Some(p) => f.cool.ask(Some(p)).map(|_| ()),
                        // no snap peer left: fails before any ask
                        None => Err(SnapSyncError::NoSnap(Duration::ZERO)),
                    }
                },
                |_| Ok(()),
            )
        };
        let mut f = Fake::default();
        // a fails, then b serves the pivot
        assert!(window(&mut f, &[Some(a), Some(b)]).is_ok());
        assert_eq!(
            f.charged,
            vec![a],
            "the failed try charges the source it asked"
        );
        let now = Instant::now();
        assert!(f.cool.cooling(&a, now) && !f.cool.cooling(&b, now));
        // the next window: no snap peer at first, then b serves again
        assert!(window(&mut f, &[None, Some(b)]).is_ok());
        assert_eq!(
            f.charged,
            vec![a],
            "b served the last pivot and must not be charged"
        );
        assert!(!f.cool.cooling(&b, Instant::now()));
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

    thread_local! {
        static SLEPT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    fn count_sleep(d: Duration) {
        SLEPT.with(|s| s.set(s.get() + d.as_secs()));
    }

    thread_local! {
        /// The run that the next pause follows, and every pause as (run, seconds).
        static RUN: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        static PAUSES: std::cell::RefCell<Vec<(u32, u64)>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    fn record_sleep(d: Duration) {
        PAUSES.with(|p| {
            p.borrow_mut()
                .push((RUN.with(std::cell::Cell::get), d.as_secs()))
        });
    }
    fn recorded() -> Vec<(u32, u64)> {
        PAUSES.with(|p| std::mem::take(&mut *p.borrow_mut()))
    }
    fn recording(limit: u64) -> Patience {
        RUN.with(|r| r.set(0));
        let _ = recorded();
        Patience {
            durable: true,
            pause: record_sleep,
            limit: Duration::from_secs(limit),
        }
    }
    fn next_run() -> u32 {
        RUN.with(|r| {
            r.set(r.get() + 1);
            r.get()
        })
    }
    /// The waits one budget gives without a new row: STALL_WAIT doubled up to STALL_WAIT_CAP,
    /// until `limit` has been waited.
    fn schedule(limit: u64) -> Vec<u64> {
        let (mut w, mut total, mut out) = (STALL_WAIT.as_secs(), 0, vec![]);
        while total < limit {
            out.push(w);
            total += w;
            w = (w * 2).min(STALL_WAIT_CAP.as_secs());
        }
        out
    }

    /// The waits after peer failures in a row follow the "no data" schedule (5, 10, 20,
    /// 40, then 60 s), never pass the cap, and stop once the 2 h budget is spent.
    #[test]
    fn peer_failure_waits_double_to_the_cap_within_the_limit() {
        let limit = STALL_LIMIT.as_secs();
        let patience = recording(limit);
        let mut runs = 0u32;
        let r = repivot_with(
            &mut (),
            |_| Ok(((), B256::repeat_byte(1))),
            |r| Ok(StateStore::new(r)),
            |_: &mut StateStore, _| {
                runs = next_run();
                Err(SyncError::Peer(xone_snap::client::PeerError::Timeout))
            },
            patience,
        );
        assert!(r.is_err());
        let waits: Vec<u64> = recorded().into_iter().map(|(_, s)| s).collect();
        assert_eq!(waits[..5], [5, 10, 20, 40, 60]);
        assert_eq!(waits, schedule(limit));
        assert!(waits.iter().all(|w| *w <= STALL_WAIT_CAP.as_secs()));
        let total: u64 = waits.iter().sum();
        assert!(
            limit <= total && total < limit + STALL_WAIT_CAP.as_secs(),
            "{total}"
        );
        // MAX_PEER_FAILURES without a wait, one failure per wait, and the failure that gives up
        assert_eq!(runs as usize, MAX_PEER_FAILURES as usize + waits.len() + 1);
    }

    /// "no data" moves and peer failures without a new row share one budget: the
    /// peer failures go on from the wait the "no data" stall reached, and the total stays one limit.
    #[test]
    fn no_data_and_peer_failures_share_one_budget() {
        let limit = STALL_LIMIT.as_secs();
        let patience = recording(limit);
        let r = repivot_with(
            &mut (),
            |_| Ok(((), B256::repeat_byte(1))),
            |r| Ok(StateStore::new(r)),
            |_: &mut StateStore, _| {
                if next_run() <= MAX_REPIVOTS {
                    return Err(SyncError::Unavailable);
                }
                Err(SyncError::Peer(xone_snap::client::PeerError::Disconnected))
            },
            patience,
        );
        assert!(matches!(r, Err(SnapSyncError::State(SyncError::Peer(_)))));
        let p = recorded();
        // the first wait is the "no data" stall at move MAX_REPIVOTS; the rest follow peer failures
        assert_eq!(p[0], (MAX_REPIVOTS, 5));
        assert!(p[1..].iter().all(|(run, _)| *run > MAX_REPIVOTS));
        let waits: Vec<u64> = p.into_iter().map(|(_, s)| s).collect();
        assert_eq!(waits, schedule(limit), "one schedule, one budget");
    }

    /// A new row restarts the count and the budget. After two waits (5 and 10 s) a run
    /// adds a row and fails: the next MAX_PEER_FAILURES - 1 failures do not wait, and the next wait
    /// is STALL_WAIT again, not 20 s.
    #[test]
    fn a_new_row_restarts_the_peer_failure_budget() {
        let patience = recording(STALL_LIMIT.as_secs());
        let m = MAX_PEER_FAILURES;
        let row_run = m + 3;
        let r = repivot_with(
            &mut (),
            |_| Ok(((), B256::repeat_byte(1))),
            |r| Ok(StateStore::new(r)),
            |st: &mut StateStore, _| {
                let n = next_run();
                if n == row_run {
                    st.accounts.insert(B256::repeat_byte(9), Account::default());
                }
                if n > row_run + m {
                    return Ok(());
                }
                Err(SyncError::Peer(xone_snap::client::PeerError::Disconnected))
            },
            patience,
        );
        assert!(r.is_ok());
        assert_eq!(
            recorded(),
            [(m + 1, 5), (m + 2, 10), (row_run + m, 5)],
            "the row resets the count and the next wait"
        );
    }

    /// Row 64 of docs/assurance/invariants.tsv (F-1), the TLC path of
    /// `verify/tla/SnapRepivot.tla` (`DurableNeverGivesUpEarly`) on the code: a durable download
    /// that fails against its peers in a row waits like it does for "no data", and gives up only
    /// when the waiting passes the limit with no new row.
    #[test]
    fn a_durable_download_waits_out_peer_failures_in_a_row() {
        let root = |n: u8| B256::repeat_byte(n);
        let durable = |limit| Patience {
            durable: true,
            pause: count_sleep,
            limit: Duration::from_secs(limit),
        };
        let disconnect = || Err(SyncError::Peer(xone_snap::client::PeerError::Disconnected));
        // never served: it waits past MAX_PEER_FAILURES and stops once the limit is spent
        SLEPT.with(|s| s.set(0));
        let mut runs = 0u32;
        let r = repivot_with(
            &mut (),
            |_| Ok(((), root(1))),
            |r| Ok(StateStore::new(r)),
            |_: &mut StateStore, _| {
                runs += 1;
                disconnect()
            },
            durable(3600),
        );
        assert!(r.is_err());
        assert!(runs > MAX_PEER_FAILURES + 1, "{runs}");
        assert!(SLEPT.with(std::cell::Cell::get) >= 3600);
        // a peer that serves again after 3 * MAX_PEER_FAILURES failures: the download completes
        SLEPT.with(|s| s.set(0));
        let mut runs = 0u32;
        let r = repivot_with(
            &mut (),
            |_| Ok(((), root(1))),
            |r| Ok(StateStore::new(r)),
            |_: &mut StateStore, _| {
                runs += 1;
                if runs > 3 * MAX_PEER_FAILURES {
                    return Ok(());
                }
                disconnect()
            },
            durable(3600),
        );
        assert!(r.is_ok());
        assert!(SLEPT.with(std::cell::Cell::get) > 0);
    }

    /// A durable download that peers stop serving waits and moves again, with its rows,
    /// instead of stopping after MAX_REPIVOTS empty moves; it stops once the waiting passes the limit.
    #[test]
    fn a_durable_download_waits_out_peers_that_serve_no_root() {
        let root = |n: u8| B256::repeat_byte(n);
        let durable = |limit| Patience {
            durable: true,
            pause: count_sleep,
            limit: Duration::from_secs(limit),
        };
        SLEPT.with(|s| s.set(0));
        // 3 stalls of MAX_REPIVOTS empty moves, then the peers serve again: the rows of before stay
        let mut runs = 0u32;
        let (_, st) = repivot_with(
            &mut (),
            |_| Ok(((), root(1))),
            |r| Ok(StateStore::new(r)),
            |st: &mut StateStore, _| {
                runs += 1;
                if runs == 1 {
                    st.accounts.insert(root(9), Account::default());
                }
                if runs > 3 * MAX_REPIVOTS + 1 {
                    return Ok(());
                }
                Err(SyncError::Unavailable)
            },
            durable(3600),
        )
        .unwrap();
        assert_eq!(
            st.accounts.len(),
            1,
            "the rows proven before the stall stay"
        );
        // waits of 5, 10 and 20 s
        assert_eq!(SLEPT.with(std::cell::Cell::get), 35);

        // no row at all: waits 5, 10, 20 (35 s >= 30 s), then the next stall stops it
        SLEPT.with(|s| s.set(0));
        let mut runs = 0u32;
        let e = repivot_with(
            &mut (),
            |_| Ok(((), root(1))),
            |r| Ok(StateStore::new(r)),
            |_: &mut StateStore, _| {
                runs += 1;
                Err(SyncError::Unavailable)
            },
            durable(30),
        );
        assert!(matches!(
            e,
            Err(SnapSyncError::State(SyncError::Unavailable))
        ));
        assert_eq!(runs, 4 * MAX_REPIVOTS);
        assert_eq!(SLEPT.with(std::cell::Cell::get), 35);

        // a memory store still stops at MAX_REPIVOTS empty moves, without waiting
        SLEPT.with(|s| s.set(0));
        let mut runs = 0u32;
        let e = repivot_with(
            &mut (),
            |_| Ok(((), root(1))),
            |r| Ok(StateStore::new(r)),
            |_: &mut StateStore, _| {
                runs += 1;
                Err(SyncError::Unavailable)
            },
            Patience {
                durable: false,
                pause: count_sleep,
                limit: Duration::from_secs(3600),
            },
        );
        assert!(e.is_err());
        assert_eq!((runs, SLEPT.with(std::cell::Cell::get)), (MAX_REPIVOTS, 0));
    }

    /// A new row resets the wait: a durable download that gains rows between stalls never reaches
    /// the limit.
    #[test]
    fn a_new_row_resets_the_stall_wait() {
        let root = |n: u8| B256::repeat_byte(n);
        SLEPT.with(|s| s.set(0));
        let mut runs = 0u32;
        let (_, st) = repivot_with(
            &mut (),
            |_| Ok(((), root(1))),
            |r| Ok(StateStore::new(r)),
            |st: &mut StateStore, _| {
                runs += 1;
                // a row after every stall
                if runs.is_multiple_of(MAX_REPIVOTS + 1) {
                    st.accounts.insert(
                        B256::with_last_byte(u8::try_from(runs / 65).unwrap()),
                        Account::default(),
                    );
                }
                if runs > 5 * (MAX_REPIVOTS + 1) {
                    return Ok(());
                }
                Err(SyncError::Unavailable)
            },
            Patience {
                durable: true,
                pause: count_sleep,
                limit: Duration::from_secs(5),
            },
        )
        .unwrap();
        assert_eq!(st.accounts.len(), 5);
        // each stall waited the first 5 s again
        assert_eq!(SLEPT.with(std::cell::Cell::get), 5 * 5);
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

/// A busy server answers a refused request empty (`xone_snap::server::Admission`). Over the
/// scheduler of the live download, one such peer that already served the pivot root is waited
/// for and asked again, and the sync completes; on 8 Dec 2026 a v0.2.15 client against one
/// v0.2.15 server marked it stateless instead and gave up.
#[cfg(test)]
mod busy_peer_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use alloy_primitives::B512;
    use xone_snap::{
        client::{self, Config, StateStore},
        server::{Handled, Limits, Server, Snapshot},
        testkit::flat_state,
    };

    /// One snap/1 peer, a testkit server with the node's admission, behind [`Sched`] as `Src`
    /// drives it, on a clock that moves 100 ms per answer and jumps over a refusal wait.
    struct Busy {
        sched: Sched,
        server: Server,
        base: Instant,
        ms: u64,
        empties: usize,
    }

    fn cand() -> Cand {
        Cand {
            id: PeerId::repeat_byte(1),
            snap1: true,
            snap2: false,
            xpre: false,
            faults: 0,
        }
    }

    impl PeerSource for Busy {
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
            2
        }
        fn submit(&mut self, req: Snap) {
            self.sched.submit(req, false);
        }
        fn poll(&mut self) -> Option<(u64, Result<Snap, PeerError>)> {
            loop {
                let now = self.base + Duration::from_millis(self.ms);
                for (peer, req) in self.sched.assign(now, &[cand()]) {
                    self.ms += 100;
                    match self.server.handle(B512::repeat_byte(1), self.ms, &req) {
                        Handled::Reply(m) => {
                            self.sched.reply(peer, now, m, 1, &[cand()]);
                        }
                        Handled::RateExceeded { reply, .. } => {
                            self.empties += 1;
                            self.sched.reply(peer, now, reply, 1, &[cand()]);
                        }
                        Handled::Disconnect => self.sched.lost(&peer),
                    }
                }
                if let Some(done) = self.sched.pop_done() {
                    return Some(done);
                }
                if self.sched.is_idle() {
                    return None;
                }
                match self.sched.next_wake(now) {
                    Some(t) => self.ms += u64::try_from((t - now).as_millis()).unwrap(),
                    None if !self.sched.has_flying() => {
                        self.sched.fail_queued(PeerError::Disconnected)
                    }
                    None => {}
                }
            }
        }
    }

    #[test]
    fn snapsync_one_busy_peer_that_refuses_with_empty_is_asked_again_and_the_sync_completes() {
        let (flat, codes) = flat_state(2_000);
        let snap = Snapshot::from_flat(&flat, codes);
        let root = snap.root();
        // 64 KiB answers against a 32 KiB/s bucket: the server refuses the next request
        let limits = Limits {
            bytes_per_sec: 32 * 1024,
            ..Limits::default()
        };
        let mut src = Busy {
            sched: Sched::default(),
            server: Server::new(snap, limits),
            base: Instant::now(),
            ms: 0,
            empties: 0,
        };
        let cfg = Config {
            request_bytes: 64 * 1024,
            ..Config::default()
        };
        let mut store = StateStore::new(root);
        client::sync(&mut store, &mut src, &cfg).expect("the sync completes over one busy peer");
        assert_eq!(store.progress.verified, Some(root));
        assert!(
            src.empties > 0,
            "the server never refused: the test proves nothing"
        );
        assert_eq!(
            src.sched.stats.no_data, 0,
            "a refusal was taken as a missing root"
        );
        assert!(src.sched.stats.refused > 0);
    }
}

#[cfg(test)]
mod beacon_pivot_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// A local beacon node that answers each connection with the next of `answers`; `stop`, when
    /// given, is requested as the last answer goes out. The thread ends after the last answer.
    fn beacon(
        answers: Vec<String>,
        stop: Option<Shutdown>,
    ) -> (String, std::thread::JoinHandle<()>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let last = answers.len();
        let t = std::thread::spawn(move || {
            for (i, a) in answers.into_iter().enumerate() {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = std::io::Read::read(&mut s, &mut buf);
                if let Some(stop) = stop.as_ref().filter(|_| i + 1 == last) {
                    stop.request();
                }
                let _ = std::io::Write::write_all(&mut s, a.as_bytes());
            }
        });
        (url, t)
    }

    fn finalized_block() -> String {
        let body = format!(
            r#"{{"data":{{"message":{{"body":{{"execution_payload_header":{{"block_number":"4196000","block_hash":"0x{}"}}}}}}}}}}"#,
            "ab".repeat(32)
        );
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// Runs [`pivot_eth`] on a driver with no peers against `url` as `--snap.beacon`. Under
    /// cfg(test) the beacon backoff is zero, so the waits between re-asks are `d.idle(0)`: a stop
    /// check and no event read.
    fn pivot_with_beacon(url: String, stop: &Shutdown) -> R<Pivoted> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let key = secp256k1::SecretKey::from_secret_bytes([3; 32]).unwrap();
        let (peers, events) = Peers::new(xone_net::peers::Config::new("t", 1, B256::ZERO), key);
        let mut d = Drv {
            h: rt.handle().clone(),
            view: super::super::snapview::Handle::default(),
            peers,
            events,
            known: BTreeMap::new(),
            next_id: 0,
            stop,
            faults: Faults::default(),
            pivot: PivotCool::default(),
            n: Counts::default(),
            shard_ids: Vec::new(),
            sched: Sched::default(),
            root: None,
            root_until: None,
            root_moved: None,
            recent: VecDeque::new(),
            served: BTreeMap::new(),
            dump: std::env::temp_dir().join("xone-5754-snap-fault.txt"),
            want_snap: std::sync::Arc::default(),
            gap_pools: HashMap::new(),
            chained: BTreeMap::new(),
            window_kept: HashMap::new(),
            witnessed: HashMap::new(),
        };
        let mut cfg = Config::default();
        cfg.sync.snap_beacon = Some(url);
        let mut spec = xone_chainspec::Network::Mainnet.spec();
        spec.ethereum_rules = true;
        pivot_eth(&mut d, &cfg, &spec)
    }

    /// A beacon node that does not answer the first round is asked again at the pivot: its second
    /// answer is taken and the pivot goes on to pick a source peer (none here: `NoSnap`), instead
    /// of ending with the `--snap.beacon` I/O error.
    #[test]
    fn the_pivot_asks_a_beacon_node_that_did_not_answer_again_and_goes_on() {
        // round one: the blinded, full and envelope reads each get a close with no answer;
        // round two: the blinded block answers
        let mut answers = vec![String::new(); 3];
        answers.push(finalized_block());
        let (url, t) = beacon(answers, None);
        let stop = Shutdown::default();
        let r = pivot_with_beacon(url, &stop);
        assert!(
            matches!(r, Err(SnapSyncError::NoSnap(_))),
            "{:?}",
            r.as_ref().err()
        );
        // every answer was read: one failed round, then the one that answered
        t.join().unwrap();
        assert!(!stop.is_requested());
    }

    /// A stop requested while the pivot waits to ask the beacon node again ends the pivot with the
    /// stop, not with the `--snap.beacon` I/O error, and the beacon node is not asked again.
    #[test]
    fn a_stop_during_the_beacon_wait_at_the_pivot_ends_it_with_the_stop() {
        let stop = Shutdown::default();
        // the stop is requested as the last read of round one is answered (empty): the wait that
        // follows sees it; the server answers no fourth connection
        let (url, t) = beacon(vec![String::new(); 3], Some(stop.clone()));
        let r = pivot_with_beacon(url, &stop);
        assert!(
            matches!(r, Err(SnapSyncError::Stopped)),
            "{:?}",
            r.as_ref().err()
        );
        t.join().unwrap();
        assert!(stop.is_requested());
    }
}
