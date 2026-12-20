//! CL-driven Engine API backfill.
//!
//! When a consensus client calls `forkchoiceUpdated` / `newPayload` with a hash this node
//! does not have, the Engine API records that hash with [`Core::engine_request_backfill`] and
//! answers `SYNCING`. This service takes the hash, walks headers backward over devp2p `eth`
//! peers until it reaches a known parent, downloads the bodies, and executes the run forward
//! with [`Core::engine_store_payload`] (the canonical head stays put until forkchoice adopts
//! it). Snap sync is not used here.
//!
//! The fetched headers go to an append-only journal in the datadir ([`super::engine_journal`],
//! part of persisting and bounding the backfill): after a restart the walk resumes from it instead of from the CL head alone.
//! A walk from an empty datadir to a head more than [`FAR_HEAD`] blocks away says once that
//! `--syncmode snap --snap.beacon` reaches it faster ([`far_head_advice`]). A node started in
//! full mode with `--snap.beacon` on an empty datadir already switches to snap at start when the
//! finalized block is that far (`services::auto_snap`). The in-RAM index of a walk is bounded by
//! [`MAX_WALK`]; links beyond that live in the journal sidecar and the walk continues.

use std::{
    collections::{HashMap, VecDeque},
    time::Duration,
};

use alloy_primitives::B256;
use tokio::{
    runtime::Handle,
    sync::{mpsc, watch},
    time::{timeout, Instant},
};
use xone_consensus::verify::Body;
use xone_net::{
    eth::{GetHeaders, Message, Origin},
    peers::{Event, Peers},
    rlpx::PeerId,
};
use xone_primitives::Header;

use super::{
    chain::to_body,
    core::Core,
    engine_journal::{Entry, Journal, Resumed},
};
use crate::lifecycle::{Service, ServiceError};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE: Duration = Duration::from_secs(2);
/// Request ids live in a band above the history backfill service (`1 << 40`).
const ID_BASE: u64 = 3 << 40;
const HEADER_BATCH: u64 = 192;
/// Bodies asked per request. geth answers up to 1024 bodies within its 2 MiB soft limit and a
/// shorter reply is kept as a prefix; with one request in flight, 32 per round trip held the
/// Hoodi test backfill to ~18 blocks/s.
const BODY_BATCH: usize = 128;
const EXECUTE_BATCH: usize = 64;
/// a job with no executed block and no new header this long logs a warning.
const NO_PROGRESS: Duration = Duration::from_secs(60);
/// Blocks between an empty datadir and the CL head above which the walk advises snap sync:
/// about two weeks of 12 s slots. At the ~270 headers/s of the Hoodi walk, that is ~6 min of
/// headers before any execution; mainnet (~24M blocks) is ~25 h.
pub(crate) const FAR_HEAD: u64 = 100_000;
/// the most walked headers the in-RAM index holds (about 100 B each: hash, parent,
/// journal offset), so a walk costs at most ~400 MB. Past it the walk evicts journaled links and
/// resolves them from the sidecar; it does not stop. Hoodi is already longer than this bound.
pub(crate) const MAX_WALK: usize = 4_000_000;

pub struct EngineSyncService {
    core: std::sync::Arc<Core>,
    peers: Peers,
    rt: Handle,
    stop: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
    era: Option<EraOrigin>,
}

/// where the backfill reads era1 / EraE files from (`--era.path` / `--era.url`).
#[derive(Debug, Clone)]
pub enum EraOrigin {
    Path(std::path::PathBuf),
    Url(String),
}

type SharedEra = std::sync::Arc<std::sync::Mutex<crate::era_source::EraSource>>;

fn open_era(core: &Core, origin: &EraOrigin) -> Option<SharedEra> {
    let genesis = core.spec.genesis_hash;
    let src = match origin {
        EraOrigin::Path(p) => crate::era_source::EraSource::dir(p, genesis),
        EraOrigin::Url(u) => {
            crate::era_source::EraSource::url(u, &core.dir.join("era-cache"), genesis)
        }
    };
    match src {
        Ok(s) => {
            eprintln!(
                "engine-sync: era source with epochs up to {}",
                s.last_epoch().map_or("none".into(), |e| e.to_string())
            );
            Some(std::sync::Arc::new(std::sync::Mutex::new(s)))
        }
        Err(e) => {
            eprintln!("engine-sync: era source not used: {e}; blocks come from peers");
            None
        }
    }
}

impl EngineSyncService {
    pub fn new(core: std::sync::Arc<Core>, peers: Peers, rt: Handle) -> Self {
        let (stop, _) = watch::channel(false);
        Self {
            core,
            peers,
            rt,
            stop,
            task: None,
            era: None,
        }
    }

    /// read blocks from era1 / EraE files of a directory or mirror before peers.
    #[must_use]
    pub fn with_era(mut self, era: Option<EraOrigin>) -> Self {
        self.era = era;
        self
    }
}

impl Service for EngineSyncService {
    fn name(&self) -> &str {
        "engine-sync"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        if !self.core.spec.ethereum_rules {
            return Ok(());
        }
        let events = self.peers.subscribe();
        let mut stop = self.stop.subscribe();
        let core = self.core.clone();
        let peers = self.peers.clone();
        let era = self.era.clone();
        self.task = Some(self.rt.spawn(async move {
            run(core, peers, events, &mut stop, era).await;
        }));
        eprintln!("engine-sync: listening for Engine API backfill requests");
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.send_replace(true);
        if let Some(t) = self.task.take() {
            let _ = self
                .rt
                .block_on(async { timeout(Duration::from_millis(1500), t).await });
        }
    }
}

struct Peer {
    version: u64,
    /// Requests this peer answered, and failures since its last answer (#1519-style positive
    /// reputation, local to the backfill).
    served: u64,
    failed: u32,
    /// Not asked again before this instant after a failure.
    benched: Option<Instant>,
}

impl Peer {
    fn new(version: u64) -> Self {
        Self {
            version,
            served: 0,
            failed: 0,
            benched: None,
        }
    }
}

struct Cached {
    parent: B256,
    kept: Kept,
}

enum Kept {
    Disk(u64),
    Mem(Box<Header>),
}

impl Job {
    fn parent_of(&self, h: B256, journal: &Journal) -> Option<B256> {
        self.headers
            .get(&h)
            .map(|c| c.parent)
            .or_else(|| journal.index_get(h).map(|(p, _)| p))
    }

    fn keep_journaled(&mut self, entries: Vec<Entry>) {
        for e in entries {
            self.headers.insert(
                e.hash,
                Cached {
                    parent: e.parent,
                    kept: Kept::Disk(e.offset),
                },
            );
        }
        self.spill(MAX_WALK);
    }

    /// Drop journaled index entries until the in-RAM map is within `cap`. The sidecar still
    /// resolves those hashes. Entries on the live cursor, target, tip, or the next execute path
    /// stay cached.
    fn spill(&mut self, cap: usize) {
        if self.headers.len() <= cap {
            return;
        }
        let mut keep = std::collections::HashSet::from([self.target, self.cursor]);
        if let Some(t) = self.tip {
            keep.insert(t);
        }
        if let Some((_, path)) = &self.path {
            keep.extend(path.iter().copied().take(BODY_BATCH * 4));
        }
        let evict: Vec<B256> = self
            .headers
            .iter()
            .filter(|(h, c)| !keep.contains(*h) && matches!(c.kept, Kept::Disk(_)))
            .map(|(h, _)| *h)
            .collect();
        for h in evict {
            if self.headers.len() <= cap {
                break;
            }
            self.headers.remove(&h);
        }
    }

    fn keep_in_memory(&mut self, h: Header) {
        self.headers.insert(
            h.hash(),
            Cached {
                parent: h.parent_hash,
                kept: Kept::Mem(Box::new(h)),
            },
        );
    }

    fn header(&self, hash: B256, journal: &Journal) -> Result<Header, String> {
        match self.headers.get(&hash).map(|c| &c.kept) {
            Some(Kept::Mem(h)) => Ok((**h).clone()),
            Some(Kept::Disk(at)) => journal
                .read_at(*at)
                .map_err(|e| format!("backfill journal read of {hash}: {e}")),
            None => match journal.index_get(hash) {
                Some((_, at)) => journal
                    .read_at(at)
                    .map_err(|e| format!("backfill journal read of {hash}: {e}")),
                None => Err(format!("header {hash} is not cached")),
            },
        }
    }
}

struct Job {
    target: B256,
    /// Next hash whose header we still need (the current reverse-walk cursor).
    cursor: B256,
    /// Walk from a newer target down to the cached headers; `cursor` resumes after it.
    tip: Option<B256>,
    /// The walked headers by hash: the parent link, and the journal offset of the header (or
    /// the header itself when the journal could not take it). Bounded by [`MAX_WALK`]; the
    /// journal sidecar holds the rest.
    headers: HashMap<B256, Cached>,
    bodies: HashMap<B256, Body>,
    /// the peer each body in `bodies` came from, so a body that fails to import benches
    /// the peer that served it and the next fetch of it goes to another peer.
    body_from: HashMap<B256, PeerId>,
    /// The fetched body whose block was refused at the last execute, until its sender is rated.
    refused: Option<B256>,
    /// Once the walk is connected: the run to execute, oldest first, and the target it leads to.
    /// Computed once per target instead of a full walk on every step.
    path: Option<(B256, VecDeque<B256>)>,
    started: Instant,
    last_log: Instant,
    executed: u64,
    /// The far-head advice was checked (once per process, on the first batch from the target).
    advised: bool,
    /// the last executed block or cached header, and the last no-progress warning.
    progress: Instant,
    warned: Instant,
}

/// The advice to log when the walk starts at `local` (the stored head) for a target at
/// `target`: only from an empty datadir (genesis head) and a gap above [`FAR_HEAD`].
pub(crate) fn far_head_advice(local: u64, target: u64) -> Option<String> {
    let gap = target.saturating_sub(local);
    (local == 0 && gap > FAR_HEAD).then(|| {
        format!(
            "engine-sync: the CL head {target} is {gap} blocks above an empty datadir; the header walk and full execution from genesis take long here. Stop the node, and start it on the empty datadir with --syncmode snap --snap.beacon <beacon API URL> to begin at the finalized block"
        )
    })
}

async fn run(
    core: std::sync::Arc<Core>,
    peers: Peers,
    mut events: mpsc::Receiver<Event>,
    stop: &mut watch::Receiver<bool>,
    era: Option<EraOrigin>,
) {
    // `start` subscribed before this runs, so a peer that connects from here on arrives as an
    // event; the ones already connected are read from the table. Hive: the net service
    // dials its bootnode before this service subscribes, the only peer's `Connected` event went
    // to no one, and the walk waited with no peer to ask until the test timed out.
    let mut known = connected(&peers);
    let mut next_id = ID_BASE;
    let (mut journal, mut job, era) = {
        let core = core.clone();
        match tokio::task::spawn_blocking(move || {
            let mut journal = Journal::new(&core.dir);
            let job = resume(&core, &mut journal);
            let era = era.as_ref().and_then(|o| open_era(&core, o));
            (journal, job, era)
        })
        .await
        {
            Ok(res) => res,
            Err(_) => return,
        }
    };
    let mut last_err = Instant::now() - Duration::from_secs(60);
    loop {
        if *stop.borrow() {
            return;
        }
        while let Ok(ev) = events.try_recv() {
            note(&mut known, ev);
        }
        match step(
            core.clone(),
            &peers,
            &mut events,
            &mut known,
            &mut next_id,
            &mut job,
            &mut journal,
            stop,
            era.as_ref(),
        )
        .await
        {
            Step::Idle => {
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = tokio::time::sleep(IDLE) => {}
                    ev = events.recv() => {
                        if let Some(ev) = ev {
                            note(&mut known, ev);
                        } else {
                            events = resubscribe(&peers, &mut known);
                        }
                    }
                }
            }
            Step::Again => {
                tokio::task::yield_now().await;
            }
            Step::Err(e) => {
                if last_err.elapsed() > Duration::from_secs(10) {
                    eprintln!("engine-sync: {e}");
                    last_err = Instant::now();
                }
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = tokio::time::sleep(IDLE) => {}
                    ev = events.recv() => {
                        if let Some(ev) = ev {
                            note(&mut known, ev);
                        } else {
                            events = resubscribe(&peers, &mut known);
                        }
                    }
                }
            }
        }
    }
}

enum Step {
    Idle,
    Again,
    Err(String),
}

impl Job {
    fn new(target: B256) -> Self {
        let now = Instant::now();
        Self {
            target,
            cursor: target,
            tip: None,
            headers: HashMap::new(),
            bodies: HashMap::new(),
            body_from: HashMap::new(),
            refused: None,
            path: None,
            started: now,
            last_log: now,
            executed: 0,
            advised: false,
            progress: now,
            warned: now,
        }
    }

    /// The walk a previous process journaled: the cursor moves down through the loaded headers
    /// on the first step.
    fn resumed(r: Resumed) -> Self {
        // The sidecar rebuilt by Journal::load holds every link. Caching the whole Vec here
        // would spike past [`MAX_WALK`] on a Hoodi-size journal (4.1M headers).
        let _ = r.headers;
        Self::new(r.target)
    }
}

/// Load the journaled walk, or drop a journal whose target is already stored or whose walk
/// already descended at or below the stored head without finding a stored block.
fn resume(core: &Core, journal: &mut Journal) -> Option<Job> {
    let r = journal.load()?;
    if core.engine_has_block(r.target) {
        persist(journal.clear());
        return None;
    }
    let local_head = core.head().0;
    let mut cur = r.target;
    let mut last_off = None;
    let mut steps = 0usize;
    let max_steps = r.headers.len();
    let mut connected_at = None;
    while steps < max_steps {
        if core.engine_has_block(cur) {
            connected_at = Some(cur);
            break;
        }
        let Some((parent, off)) = journal.index_get(cur) else {
            break;
        };
        last_off = Some(off);
        cur = parent;
        steps += 1;
    }
    if let Some(hit) = connected_at {
        eprintln!(
            "engine-sync: resumed backfill {} meets stored block {hit} ({} journaled headers)",
            r.target,
            r.headers.len()
        );
    } else if core.engine_has_block(cur) {
        eprintln!(
            "engine-sync: resumed backfill {} meets stored block {cur} ({} journaled headers)",
            r.target,
            r.headers.len()
        );
    } else if let Some(off) = last_off.or_else(|| r.headers.last().map(|e| e.offset)) {
        if let Ok(h) = journal.read_at(off) {
            if h.number <= local_head {
                eprintln!(
                    "engine-sync: dropping stale backfill journal {} at block {} <= stored head {local_head}",
                    r.target, h.number
                );
                persist(journal.clear());
                return None;
            }
        }
    }
    eprintln!(
        "engine-sync: resuming backfill {} with {} journaled headers",
        r.target,
        r.headers.len()
    );
    Some(Job::resumed(r))
}

/// The peers connected now, as a fresh backfill view of each.
fn connected(peers: &Peers) -> HashMap<PeerId, Peer> {
    peers
        .snapshot()
        .into_iter()
        .map(|p| (p.id, Peer::new(p.eth_version)))
        .collect()
}

/// A new event stream after the old one closed, with the connected peers it would have announced.
/// `Peers::fanout` drops a watcher whose queue is full: on a Hoodi test sync a run of slow block
/// commits filled it, the stream closed, and the backfill task returned, so import stopped for
/// 50 minutes until a restart. The peers connected meanwhile are taken from the peer table.
fn resubscribe(peers: &Peers, known: &mut HashMap<PeerId, Peer>) -> mpsc::Receiver<Event> {
    let events = peers.subscribe();
    *known = connected(peers);
    eprintln!(
        "engine-sync: peer event stream closed (queue full); subscribed again with {} peers",
        known.len()
    );
    events
}

/// A journal write failure costs only the resume after a restart: report it and go on.
fn persist(r: std::io::Result<()>) {
    if let Err(e) = r {
        eprintln!("engine-sync: backfill journal: {e}");
    }
}

fn note(known: &mut HashMap<PeerId, Peer>, ev: Event) {
    match ev {
        Event::Connected { peer, version, .. } => {
            known.insert(peer, Peer::new(version));
        }
        Event::Disconnected { peer } => {
            known.remove(&peer);
        }
        Event::Message { .. } => {}
    }
}

/// The peer to ask next: not benched, fewest failures since its last answer, most answers, then
/// the newest protocol. Live Hoodi run: always asking the same peer stalled the backfill on its
/// timeouts while another peer was idle.
fn pick(known: &HashMap<PeerId, Peer>) -> Option<PeerId> {
    pick_at(known, Instant::now())
}

fn pick_at(known: &HashMap<PeerId, Peer>, now: Instant) -> Option<PeerId> {
    known
        .iter()
        .filter(|(_, p)| p.benched.is_none_or(|t| t <= now))
        .max_by_key(|(id, p)| {
            (
                std::cmp::Reverse(p.failed),
                p.served,
                p.version,
                std::cmp::Reverse(**id),
            )
        })
        .map(|(id, _)| *id)
}

/// Record a request's outcome: an answer clears the failures; a failure benches the peer for
/// 10 s per failure in a row, at most 2 minutes.
fn rate(known: &mut HashMap<PeerId, Peer>, peer: PeerId, ok: bool, now: Instant) {
    let Some(p) = known.get_mut(&peer) else {
        return;
    };
    if ok {
        p.served = p.served.saturating_add(1);
        p.failed = 0;
        p.benched = None;
    } else {
        p.failed = p.failed.saturating_add(1);
        let secs = 10u64.saturating_mul(u64::from(p.failed)).min(120);
        p.benched = Some(now + Duration::from_secs(secs));
    }
}

fn drop_peer(peers: &Peers, known: &mut HashMap<PeerId, Peer>, peer: PeerId, why: &str) {
    eprintln!("engine-sync: dropping peer after {why}");
    let _ = peers.ban(peer);
    known.remove(&peer);
}

enum StepPlan {
    Done(Step),
    FetchBodies(Vec<B256>),
    FetchHeaders(B256),
}

fn prepare_step(
    core: &Core,
    job: &mut Option<Job>,
    journal: &mut Journal,
    era: Option<&SharedEra>,
) -> StepPlan {
    if let Some(hash) = core.take_engine_backfill() {
        if job.as_ref().map(|j| j.target) != Some(hash) {
            if core.engine_has_block(hash) {
                eprintln!("engine-sync: {hash} already stored");
            } else if let Some(j) = job.as_mut() {
                // A newer forkchoice head: keep the cached walk, link the new head down to it.
                j.target = hash;
                j.tip = Some(hash);
                persist(journal.retarget(hash));
            } else {
                eprintln!("engine-sync: backfill {hash}");
                persist(journal.start(hash));
                *job = Some(Job::new(hash));
            }
        }
    }
    let Some(j) = job.as_mut() else {
        return StepPlan::Done(Step::Idle);
    };
    if core.engine_has_block(j.target) {
        let elapsed = j.started.elapsed();
        eprintln!(
            "engine-sync: reached {} after {} executed headers in {:.1}s",
            j.target,
            j.executed,
            elapsed.as_secs_f64()
        );
        *job = None;
        persist(journal.clear());
        return StepPlan::Done(Step::Idle);
    }

    if j.progress.elapsed() > NO_PROGRESS && j.warned.elapsed() > NO_PROGRESS {
        j.warned = Instant::now();
        eprintln!(
            "engine-sync: no progress toward {} for {}s (head {}, cursor {}, tip {:?}, run {})",
            j.target,
            j.progress.elapsed().as_secs(),
            core.head().0,
            j.cursor,
            j.tip,
            j.path.as_ref().map_or(0, |(_, p)| p.len())
        );
    }

    // The walk is complete once the cursor reached a stored block. The run to execute is then
    // computed once per target ([`ensure_path`]), not on every step.
    let connected = j.tip.is_none() && core.engine_has_block(j.cursor);
    // Path building and execution run off this runtime.
    // While a newer head's walk is still linking down (`tip`), the run computed for the
    // previous target stays valid: keep executing it instead of idling for the walk.
    if connected || j.path.is_some() {
        ensure_path(core, j, journal);
        match execute_ready(core, j, journal) {
            Ok(n) if n > 0 => {
                if core.engine_has_block(j.target) || n >= EXECUTE_BATCH {
                    return StepPlan::Done(Step::Again);
                }
            }
            Ok(_) => {}
            Err(e) => return StepPlan::Done(Step::Err(e)),
        }
        // a newer head came while the walk of the previous one was still linking down,
        // and replaced it: the cached links above the stored head have a hole. Walk it again
        // from the first header that is missing, instead of returning with no work forever.
        if connected && j.path.is_none() {
            if let Some(hole) = first_missing_link(core, j, journal) {
                eprintln!(
                    "engine-sync: the walk to {} misses header {hole}; fetching it",
                    j.target
                );
                j.tip = Some(hole);
                return StepPlan::FetchHeaders(hole);
            }
        }
    }

    if let Some((_, path)) = connected.then_some(j.path.as_ref()).flatten() {
        // only the front of the run: the next bodies to fetch, not the whole chain
        let missing: Vec<B256> = path
            .iter()
            .take(BODY_BATCH * 4)
            .copied()
            .filter(|h| !j.bodies.contains_key(h) && core.engine_backfill_body(*h).is_none())
            .collect();
        if missing.is_empty() {
            ensure_path(core, j, journal);
            return match execute_ready(core, j, journal) {
                // held (gate closed, halt, sync target): wait instead of spinning
                Ok(0)
                    if j.path
                        .as_ref()
                        .and_then(|(_, p)| p.front())
                        .and_then(|h| j.header(*h, journal).ok())
                        .is_some_and(|h| core.engine_held(h.number, h.timestamp, false)) =>
                {
                    StepPlan::Done(Step::Idle)
                }
                Ok(_) => StepPlan::Done(Step::Again),
                Err(e) => StepPlan::Done(Step::Err(e)),
            };
        }
        // the blocks an era file holds are read from it, not asked of peers
        if let Some(era) = era {
            let wanted: Vec<(u64, B256)> = missing
                .iter()
                .filter_map(|h| j.header(*h, journal).ok().map(|hd| (hd.number, *h)))
                .collect();
            let got = match era.lock() {
                Ok(mut e) => e.bodies(&wanted),
                Err(_) => Vec::new(),
            };
            if !got.is_empty() {
                j.bodies.extend(got);
                return StepPlan::Done(Step::Again);
            }
        }
        return StepPlan::FetchBodies(missing.into_iter().take(BODY_BATCH).collect());
    }

    // Still missing a header on the walk: request reverse headers from the tip walk, else the cursor.
    if let Some(t) = j.tip {
        // the journal index too: a resumed job or `spill` leaves journaled links out of the map
        if core.engine_has_block(t) || j.parent_of(t, journal).is_some() {
            j.tip = None;
            return StepPlan::Done(Step::Again);
        }
    }
    if j.tip.is_none()
        && (core.engine_has_block(j.cursor) || j.parent_of(j.cursor, journal).is_some())
    {
        // down the cached links, stopping at a stored block: a journal written before the batch
        // was cut at a stored block (below) may hold genesis, whose parent is the zero hash
        while !core.engine_has_block(j.cursor) {
            let Some(p) = j.parent_of(j.cursor, journal) else {
                break;
            };
            j.cursor = p;
        }
        if core.engine_has_block(j.cursor) {
            return StepPlan::Done(Step::Again);
        }
        if let Some(h) = core.engine_header(j.cursor) {
            j.cursor = h.parent_hash;
            j.keep_in_memory(h);
        }
        return StepPlan::Done(Step::Again);
    }
    j.spill(MAX_WALK);
    StepPlan::FetchHeaders(j.tip.unwrap_or(j.cursor))
}

fn record_headers(
    core: &Core,
    j: &mut Job,
    journal: &mut Journal,
    origin: B256,
    headers: Vec<Header>,
    from_payload: bool,
) -> Result<(), String> {
    // the walk ends at the first stored block of the batch (genesis at the latest): keep
    // only the headers above it, and move the cursor onto it so the run connects
    if !j.advised && origin == j.target {
        j.advised = true;
        if let Some(msg) = headers
            .first()
            .and_then(|h| far_head_advice(core.head().0, h.number))
        {
            eprintln!("{msg}");
        }
    }
    let (headers, last_parent) = match cut_at_stored_with_floor(
        headers,
        if from_payload { 0 } else { core.head().0 },
        |h| core.engine_has_block(h),
    ) {
        CutOutcome::Continue { kept, next } => (kept, next),
        CutOutcome::ForkBelowHead { number, hash } => {
            let msg = format!(
                    "walk reached block {number} ({hash}) at or below stored head {} without finding a stored block; CL target {} is on another branch",
                    core.head().0,
                    j.target
                );
            persist(journal.clear());
            return Err(msg);
        }
    };
    if !headers.is_empty() {
        j.progress = Instant::now();
    }
    match journal.append(&headers) {
        Ok(entries) => j.keep_journaled(entries),
        Err(e) => {
            persist(Err(e));
            for h in headers {
                j.keep_in_memory(h);
            }
        }
    }
    if let Some(p) = last_parent {
        if j.tip.is_some() {
            j.tip = Some(p);
        } else {
            j.cursor = p;
        }
    }
    if j.last_log.elapsed() > Duration::from_secs(15) {
        eprintln!(
            "engine-sync: {} headers cached, cursor {}, target {}",
            j.headers.len(),
            j.cursor,
            j.target
        );
        j.last_log = Instant::now();
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "the step borrows the loop's own state piecewise"
)]
async fn step(
    core: std::sync::Arc<Core>,
    peers: &Peers,
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    next_id: &mut u64,
    job: &mut Option<Job>,
    journal: &mut Journal,
    stop: &mut watch::Receiver<bool>,
    era: Option<&SharedEra>,
) -> Step {
    // All database, history, and journal work runs off the Tokio runtime threads so `xone-rt`
    // never stalls its I/O driver behind a store lock.
    let plan = {
        let core = core.clone();
        let mut taken_job = job.take();
        let mut taken_journal = std::mem::replace(journal, Journal::new(&core.dir));
        let era = era.cloned();
        let Ok((next_job, next_journal, plan)) = tokio::task::spawn_blocking(move || {
            let plan = prepare_step(&core, &mut taken_job, &mut taken_journal, era.as_ref());
            (taken_job, taken_journal, plan)
        })
        .await
        else {
            return Step::Err("engine-sync worker panicked".into());
        };
        *job = next_job;
        *journal = next_journal;
        plan
    };

    match plan {
        StepPlan::Done(s) => {
            if matches!(s, Step::Err(_)) {
                if let Some(j) = job.as_mut() {
                    bench_refused_sender(j, known);
                }
            }
            s
        }
        StepPlan::FetchBodies(batch) => {
            let Some(j) = job.as_mut() else {
                return Step::Idle;
            };
            let Some(peer) = pick(known) else {
                return Step::Idle;
            };
            match fetch_bodies(
                peers,
                events,
                known,
                next_id,
                &peer,
                &batch,
                &mut j.bodies,
                stop,
            )
            .await
            {
                Ok(()) => {
                    rate(known, peer, true, Instant::now());
                    for h in &batch {
                        if j.bodies.contains_key(h) {
                            j.body_from.insert(*h, peer);
                        }
                    }
                    Step::Again
                }
                Err(e) => {
                    rate(known, peer, false, Instant::now());
                    Step::Err(e)
                }
            }
        }
        StepPlan::FetchHeaders(origin) => {
            // a payload `newPayload` carried is the origin of its own walk. A peer that only
            // holds its ancestors answers an empty `BlockHeaders` for it.
            let (headers, peer) = if let Some((h, body)) = core.engine_unlinked(origin) {
                if let Some(j) = job.as_mut() {
                    j.bodies.insert(origin, body);
                }
                (vec![h], None)
            } else {
                let Some(peer) = pick(known) else {
                    return Step::Idle;
                };
                match fetch_headers(peers, events, known, next_id, &peer, origin, stop).await {
                    Ok(h) => {
                        rate(known, peer, true, Instant::now());
                        (h, Some(peer))
                    }
                    Err(e) => {
                        rate(known, peer, false, Instant::now());
                        return Step::Err(e);
                    }
                }
            };
            if let Err(e) = accept_reverse_headers(origin, &headers) {
                if let Some(peer) = peer {
                    drop_peer(peers, known, peer, &e);
                }
                return Step::Err(e);
            }
            let from_payload = peer.is_none();
            let Some(mut taken_job) = job.take() else {
                return Step::Idle;
            };
            let mut taken_journal = std::mem::replace(journal, Journal::new(&core.dir));
            let Ok((next_job, next_journal, rec)) = tokio::task::spawn_blocking(move || {
                let rec = record_headers(
                    &core,
                    &mut taken_job,
                    &mut taken_journal,
                    origin,
                    headers,
                    from_payload,
                );
                (taken_job, taken_journal, rec)
            })
            .await
            else {
                return Step::Err("engine-sync worker panicked".into());
            };
            *journal = next_journal;
            if let Err(msg) = rec {
                return Step::Err(msg);
            }
            *job = Some(next_job);
            Step::Again
        }
    }
}

/// The highest hash on the walk down from the target whose header is not cached, or `None`
/// when the links reach a stored block.
fn first_missing_link(core: &Core, j: &Job, journal: &Journal) -> Option<B256> {
    let limit = j
        .headers
        .len()
        .max(journal.index_len())
        .saturating_add(HEADER_BATCH as usize);
    let mut cur = j.target;
    for _ in 0..=limit {
        if core.engine_has_block(cur) {
            return None;
        }
        match j.parent_of(cur, journal) {
            Some(p) => cur = p,
            None => return (!cur.is_zero()).then_some(cur),
        }
    }
    None
}

/// Compute the run from the first unstored block up to the target once the walk is connected
/// (again after the target moved).
fn ensure_path(core: &Core, job: &mut Job, journal: &Journal) {
    if job.path.as_ref().map(|(t, _)| *t) == Some(job.target) {
        return;
    }
    // A forkchoice head that descends from the run's target (every slot during a long
    // backfill): append the few new blocks. Recomputing the whole run instead walked every
    // cached header and asked the database for each, once per slot; on a 3.9M-header Hoodi
    // backfill that took most of each 12 s slot and import fell to ~3 blocks/s.
    let target = job.target;
    let limit = job
        .headers
        .len()
        .max(journal.index_len())
        .saturating_add(HEADER_BATCH as usize);
    let extended = match job.path.take() {
        Some((old, mut run)) => {
            if extend_path(&mut run, old, target, |h| job.parent_of(h, journal), limit) {
                Some((target, run))
            } else if job.tip.is_some() {
                // the new head is still linking down: keep executing the old run, extend it
                // once the link is made instead of rebuilding the whole run from the index
                job.path = Some((old, run));
                return;
            } else {
                None
            }
        }
        None => None,
    };
    if let Some(p) = extended {
        job.path = Some(p);
        if let Ok(h) = job.header(target, journal) {
            core.set_engine_target(h.number);
        }
        return;
    }
    job.path = path_to_known(
        job.target,
        |h| job.parent_of(h, journal),
        |h| core.engine_has_block(h),
        job.headers
            .len()
            .max(journal.index_len())
            .saturating_add(HEADER_BATCH as usize),
    )
    .map(|p| (job.target, VecDeque::from(p)));
    // eth_syncing reports the target as the highest block while the run executes
    if job.path.is_some() {
        if let Ok(h) = job.header(job.target, journal) {
            core.set_engine_target(h.number);
        }
    }
}

fn execute_ready(core: &Core, job: &mut Job, journal: &Journal) -> Result<usize, String> {
    let now = super::core::now();
    let mut n = 0;
    while n < EXECUTE_BATCH {
        let Some(hash) = job.path.as_ref().and_then(|(_, p)| p.front().copied()) else {
            break;
        };
        // the run moves the canonical head (parent made canonical, block imported), as
        // `newPayload` and `forkchoiceUpdated` do, so it takes the same lock, one block at a time.
        // Without it a late backfill of an older head unwound the head a `forkchoiceUpdated` had
        // just chosen, and that call's payload build read a head that was no longer canonical:
        // "header not found".
        let serial = core.engine_new_payload_lock();
        if !core.engine_has_block(hash) {
            let header = job.header(hash, journal)?;
            // A child of the head imports canonically: the next block executes on a committed
            // state. Stored as a side payload, a run of thousands of blocks would execute each on
            // a side view of its parent, which cannot compute a state root past the first one
            // (live Hoodi run: "block 2: ... this state cannot compute a state root").
            // The parent is stored but off the canonical chain (a side payload of an earlier run
            // or of newPayload): make it canonical first, so this block extends the head. The
            // parent is an ancestor of the target, the chain the consensus client asked for.
            if core.head().1 != header.parent_hash && core.engine_has_block(header.parent_hash) {
                match core.engine_set_canonical(header.parent_hash, now) {
                    // gate closed, halt or sync target: the run waits, the walk goes on
                    Err(super::core::CoreError::Held) => break,
                    Err(e) => {
                        job.path = None;
                        return Err(format!("execute {hash}: canonical parent: {e}"));
                    }
                    Ok(_) => {}
                }
            }
            // gate closed, halt or sync target: the run waits, the walk goes on. The halt is
            // marked reached only for a block on the head.
            if core.engine_held(
                header.number,
                header.timestamp,
                core.head().1 == header.parent_hash,
            ) {
                break;
            }
            let (body, fetched) = if let Some(b) = job.bodies.remove(&hash) {
                (b, true)
            } else if let Some(b) = core.engine_backfill_body(hash) {
                (b, false)
            } else {
                break;
            };
            let parent = header.parent_hash;
            let r = if core.head().1 == header.parent_hash {
                core.import(header, body, now).map(|_| ())
            } else {
                core.engine_store_payload(header, body, now).map(|_| ())
            };
            // the gate closed after the check above: the stored body (stash) is taken again
            if matches!(r, Err(super::core::CoreError::Held)) {
                break;
            }
            if let Err(e) = r {
                // the run past a refused block cannot be executed: walk it again
                // the refused block and every block of the run above it are INVALID, with the
                // refused block's parent as the latest valid ancestor
                for h in job.path.iter().flat_map(|(_, p)| p.iter()) {
                    core.engine_note_refused(*h, parent, &e);
                }
                job.path = None;
                if fetched {
                    job.refused = Some(hash);
                }
                return Err(format!("execute {hash}: {e}"));
            }
            job.body_from.remove(&hash);
            n += 1;
            job.executed += 1;
            job.progress = Instant::now();
        }
        if let Some((_, p)) = job.path.as_mut() {
            p.pop_front();
        }
        // stored: its index entry is no longer needed
        job.headers.remove(&hash);
        // let a waiting engine call take the lock before the next block
        drop(serial);
        std::thread::yield_now();
    }
    if n > 0 && job.last_log.elapsed() > Duration::from_secs(10) {
        eprintln!(
            "engine-sync: executed {} of this job toward {}",
            job.executed, job.target
        );
        job.last_log = Instant::now();
    }
    Ok(n)
}

/// the block of a fetched body was refused. The body is already out of `bodies`, so it is
/// fetched again; the peer that sent it is benched like a failed request, so `pick` asks another
/// peer instead of taking the same body from the same peer on every retry.
fn bench_refused_sender(job: &mut Job, known: &mut HashMap<PeerId, Peer>) {
    if let Some(peer) = job.refused.take().and_then(|h| job.body_from.remove(&h)) {
        rate(known, peer, false, Instant::now());
    }
}

/// Split a newest-first reverse batch at its first stored block (`stored`): the headers above
/// it, and the next walk position, which is the stored block itself, else the parent of the
/// last header.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CutOutcome {
    Continue {
        kept: Vec<Header>,
        next: Option<B256>,
    },
    ForkBelowHead {
        number: u64,
        hash: B256,
    },
}

pub(crate) fn cut_at_stored(
    mut headers: Vec<Header>,
    stored: impl Fn(B256) -> bool,
) -> (Vec<Header>, Option<B256>) {
    if let Some(i) = headers.iter().position(|h| stored(h.hash())) {
        let hit = headers[i].hash();
        headers.truncate(i);
        return (headers, Some(hit));
    }
    let next = headers.last().map(|h| h.parent_hash);
    (headers, next)
}

pub(crate) fn cut_at_stored_with_floor(
    headers: Vec<Header>,
    local_head: u64,
    stored: impl Fn(B256) -> bool,
) -> CutOutcome {
    let orig_len = headers.len();
    let (kept, next) = cut_at_stored(headers, &stored);
    if kept.len() < orig_len || next.is_some_and(&stored) {
        return CutOutcome::Continue { kept, next };
    }
    if let Some(crossed) = kept.iter().find(|h| h.number <= local_head) {
        return CutOutcome::ForkBelowHead {
            number: crossed.number,
            hash: crossed.hash(),
        };
    }
    CutOutcome::Continue { kept, next }
}

/// Headers as a peer returns them for a reverse `GetBlockHeaders` from `origin`.
/// Newest first: `headers[0].hash() == origin`, each next header is the parent, and
/// the block number decreases by one.
pub(crate) fn accept_reverse_headers(origin: B256, headers: &[Header]) -> Result<(), String> {
    if headers.is_empty() {
        return Err("empty header batch".into());
    }
    if headers[0].hash() != origin {
        return Err(format!(
            "first header {} is not origin {origin}",
            headers[0].hash()
        ));
    }
    for w in headers.windows(2) {
        if w[1].hash() != w[0].parent_hash {
            return Err(format!(
                "header {} is not the parent of {}",
                w[1].hash(),
                w[0].hash()
            ));
        }
        if w[1].number.saturating_add(1) != w[0].number {
            return Err(format!(
                "header numbers {} then {} are not consecutive",
                w[0].number, w[1].number
            ));
        }
    }
    Ok(())
}

/// Extend `run`, the oldest-first path to `old`, by the blocks from the child of `old` up to
/// `target`. False, leaving `run` as it was, when `target` does not descend from `old` within
/// `limit` cached links (a reorg below `old`): the caller then computes the run again.
pub(crate) fn extend_path(
    run: &mut VecDeque<B256>,
    old: B256,
    target: B256,
    parent_of: impl Fn(B256) -> Option<B256>,
    limit: usize,
) -> bool {
    match path_to_known(target, parent_of, |h| h == old, limit) {
        Some(ext) => {
            run.extend(ext);
            true
        }
        None => false,
    }
}

/// Walk from `target` down the parent links (`parent_of`, at most `limit` steps) until `known`
/// is true of a parent. Returns the oldest-first hashes from the first unknown child of a known
/// parent up to `target`; `None` while the walk is incomplete.
pub(crate) fn path_to_known(
    target: B256,
    parent_of: impl Fn(B256) -> Option<B256>,
    known: impl Fn(B256) -> bool,
    limit: usize,
) -> Option<Vec<B256>> {
    if known(target) {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let mut cur = target;
    for _ in 0..=limit {
        let parent = parent_of(cur)?;
        out.push(cur);
        if known(parent) {
            out.reverse();
            return Some(out);
        }
        cur = parent;
    }
    None
}

async fn fetch_headers(
    peers: &Peers,
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    next_id: &mut u64,
    peer: &PeerId,
    origin: B256,
    stop: &mut watch::Receiver<bool>,
) -> Result<Vec<Header>, String> {
    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    peers
        .send(
            peer,
            Message::GetBlockHeaders {
                id: Some(id),
                query: GetHeaders {
                    origin: Origin::Hash(origin),
                    amount: HEADER_BATCH,
                    skip: 0,
                    reverse: true,
                },
            },
        )
        .map_err(|e| e.to_string())?;
    let headers = wait_msg(events, known, peer, id, stop, |m| match m {
        Message::BlockHeaders { headers, .. } => Some(headers.clone()),
        _ => None,
    })
    .await?;
    if headers.is_empty() {
        return Err("peer returned no headers".into());
    }
    // A peer may send oldest-first; the verifier wants newest-first from the origin.
    let mut headers = headers;
    if headers.len() >= 2 && headers[0].number < headers[headers.len() - 1].number {
        headers.reverse();
    }
    Ok(headers)
}

#[allow(
    clippy::too_many_arguments,
    reason = "the fetch borrows the loop's own state piecewise"
)]
async fn fetch_bodies(
    peers: &Peers,
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    next_id: &mut u64,
    peer: &PeerId,
    hashes: &[B256],
    bodies: &mut HashMap<B256, Body>,
    stop: &mut watch::Receiver<bool>,
) -> Result<(), String> {
    if hashes.is_empty() {
        return Ok(());
    }
    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    peers
        .send(
            peer,
            Message::GetBlockBodies {
                id: Some(id),
                hashes: hashes.to_vec(),
            },
        )
        .map_err(|e| e.to_string())?;
    let raw = wait_msg(events, known, peer, id, stop, |m| match m {
        Message::BlockBodies { bodies, .. } => Some(bodies.clone()),
        _ => None,
    })
    .await?;
    match body_reply(hashes.len(), raw.len()) {
        BodyReply::TooMany => {
            drop_peer(peers, known, *peer, "more bodies than requested");
            return Err(format!("got {} bodies, wanted {}", raw.len(), hashes.len()));
        }
        BodyReply::Empty => return Err(format!("peer has none of {} bodies", hashes.len())),
        BodyReply::Prefix => {}
    }
    // eth/66+: a reply may stop early at the peer's size limit (geth `softResponseLimit`, 2 MiB);
    // the bodies come in request order, so the reply covers a prefix of the hashes. A body that
    // does not match its header is refused when the block is imported.
    for (hash, raw) in hashes.iter().copied().zip(raw) {
        let (body, _) = to_body(raw);
        bodies.insert(hash, body);
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BodyReply {
    /// Some or all of the requested bodies, in request order.
    Prefix,
    /// Nothing: the peer does not have them (it may be syncing itself).
    Empty,
    /// More than requested: a broken peer.
    TooMany,
}

pub(crate) fn body_reply(wanted: usize, got: usize) -> BodyReply {
    if got > wanted {
        BodyReply::TooMany
    } else if got == 0 {
        BodyReply::Empty
    } else {
        BodyReply::Prefix
    }
}

async fn wait_msg<T>(
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    peer: &PeerId,
    id: u64,
    stop: &mut watch::Receiver<bool>,
    take: impl Fn(&Message) -> Option<T>,
) -> Result<T, String> {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    loop {
        if *stop.borrow() {
            return Err("stopped".into());
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("request timed out".into());
        }
        tokio::select! {
            _ = stop.changed() => return Err("stopped".into()),
            _ = tokio::time::sleep(left) => return Err("request timed out".into()),
            ev = events.recv() => {
                let Some(ev) = ev else { return Err("peer event stream closed".into()); };
                match ev {
                    Event::Message { peer: p, msg, .. } if p == *peer => {
                        if msg_id(&msg) == Some(id) {
                            if let Some(v) = take(&msg) {
                                return Ok(v);
                            }
                        }
                    }
                    ev => note(known, ev),
                }
            }
        }
    }
}

fn msg_id(msg: &Message) -> Option<u64> {
    match msg {
        Message::BlockHeaders { id, .. } | Message::BlockBodies { id, .. } => *id,
        _ => None,
    }
}

/// Test hook: execute `run` (oldest first, bodies in hand) the way the walk does, with the
/// refusal bookkeeping of [`execute_ready`].
#[cfg(test)]
pub(crate) fn execute_run_for_test(core: &Core, run: Vec<(Header, Body)>) -> Result<usize, String> {
    let mut job = Job::new(run.last().map(|(h, _)| h.hash()).unwrap_or_default());
    let journal = Journal::new(&core.dir);
    let mut path = VecDeque::new();
    for (h, b) in run {
        let hash = h.hash();
        path.push_back(hash);
        job.bodies.insert(hash, b);
        job.keep_in_memory(h);
    }
    job.path = Some((job.target, path));
    execute_ready(core, &mut job, &journal)
}

/// A backfill driven step by step without peers: `headers` answers a reverse header request
/// from an origin and `bodies` a body request, as a peer would.
#[cfg(test)]
pub(crate) struct BackfillForTest {
    job: Option<Job>,
    journal: Journal,
}

#[cfg(test)]
pub(crate) enum StepForTest {
    Idle,
    Again,
    Err(String),
}

#[cfg(test)]
impl BackfillForTest {
    pub(crate) fn new(core: &Core) -> Self {
        Self {
            job: None,
            journal: Journal::new(&core.dir),
        }
    }

    pub(crate) fn step(
        &mut self,
        core: &Core,
        headers: impl Fn(B256) -> Vec<Header>,
        bodies: impl Fn(B256) -> Option<Body>,
    ) -> StepForTest {
        let done = |s: Step| match s {
            Step::Idle => StepForTest::Idle,
            Step::Again => StepForTest::Again,
            Step::Err(e) => StepForTest::Err(e),
        };
        match prepare_step(core, &mut self.job, &mut self.journal, None) {
            StepPlan::Done(s) => done(s),
            StepPlan::FetchBodies(batch) => {
                if let Some(j) = self.job.as_mut() {
                    for h in batch {
                        if let Some(b) = bodies(h) {
                            j.bodies.insert(h, b);
                        }
                    }
                }
                StepForTest::Again
            }
            StepPlan::FetchHeaders(origin) => {
                let (got, from_payload) = match core.engine_unlinked(origin) {
                    Some((h, b)) => {
                        if let Some(j) = self.job.as_mut() {
                            j.bodies.insert(origin, b);
                        }
                        (vec![h], true)
                    }
                    None => (headers(origin), false),
                };
                if let Err(e) = accept_reverse_headers(origin, &got) {
                    return StepForTest::Err(e);
                }
                let Some(j) = self.job.as_mut() else {
                    return StepForTest::Idle;
                };
                match record_headers(core, j, &mut self.journal, origin, got, from_payload) {
                    Ok(()) => StepForTest::Again,
                    Err(e) => {
                        self.job = None;
                        StepForTest::Err(e)
                    }
                }
            }
        }
    }

    pub(crate) fn executed(&self) -> u64 {
        self.job.as_ref().map_or(0, |j| j.executed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(number: u64, parent: B256, salt: u64) -> Header {
        Header {
            number,
            parent_hash: parent,
            gas_limit: 30_000_000,
            timestamp: salt,
            ..Header::default()
        }
    }

    #[test]
    fn a_far_head_from_an_empty_datadir_advises_snap_once_the_gap_is_large() {
        assert_eq!(far_head_advice(0, FAR_HEAD), None);
        assert_eq!(far_head_advice(0, 500), None);
        let msg = far_head_advice(0, FAR_HEAD + 1).unwrap_or_default();
        assert!(msg.contains("--syncmode snap --snap.beacon"), "{msg}");
        assert!(msg.contains(&format!("{} blocks", FAR_HEAD + 1)), "{msg}");
        // a node that already holds blocks resumes its own chain: no advice, however far
        assert_eq!(far_head_advice(1, 24_000_000), None);
        // a target below the local head never underflows
        assert_eq!(far_head_advice(0, 0), None);
    }

    #[test]
    fn the_walk_index_is_bounded() {
        // ~100 B per entry: the bound keeps the in-RAM index under half a GiB
        const { assert!(MAX_WALK * 100 < 512 << 20) };
    }

    #[test]
    fn a_walk_past_the_in_memory_cap_spills_to_the_journal_and_still_resolves_parents() {
        let dir =
            std::env::temp_dir().join(format!("xone-engine-sync-spill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let genesis = B256::from([1; 32]);
        let mut prev = genesis;
        let mut headers = Vec::new();
        for i in 1..=12u64 {
            let h = hdr(i, prev, i);
            prev = h.hash();
            headers.push(h);
        }
        let tip = headers.last().unwrap().hash();
        let mut journal = Journal::new(&dir);
        journal.start(tip).unwrap();
        let mut newest_first = headers.clone();
        newest_first.reverse();
        journal.append(&newest_first).unwrap();
        journal.rebuild_sort().unwrap();
        let r = journal.load().unwrap();
        let mut job = Job::new(r.target);
        job.keep_journaled(r.headers);
        job.spill(4);
        assert!(job.headers.len() <= 4, "ram index {}", job.headers.len());
        let mut cur = tip;
        let mut walked = 0;
        while cur != genesis {
            cur = job
                .parent_of(cur, &journal)
                .unwrap_or_else(|| panic!("parent of {cur} missing after spill"));
            walked += 1;
        }
        assert_eq!(walked, 12);
        let first = headers[0].hash();
        assert_eq!(job.header(first, &journal).unwrap().hash(), first);
        let path = path_to_known(
            tip,
            |h| job.parent_of(h, &journal),
            |h| h == genesis,
            job.headers.len().max(journal.index_len()),
        )
        .expect("connected through the sidecar");
        assert_eq!(path.first().copied(), Some(headers[0].hash()));
        assert_eq!(path.last().copied(), Some(tip));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Live Hoodi run: the batch that reached genesis was cached whole, the cursor became the
    /// zero parent of genesis, and every peer was dropped for not answering that origin.
    #[test]
    fn a_batch_that_reaches_a_stored_block_stops_on_it() {
        let g = hdr(0, B256::ZERO, 0);
        let a = hdr(1, g.hash(), 1);
        let b = hdr(2, a.hash(), 2);
        let stored = |h: B256| h == g.hash();
        let (kept, next) = cut_at_stored(vec![b.clone(), a.clone(), g.clone()], stored);
        assert_eq!(kept, vec![b.clone(), a.clone()]);
        assert_eq!(next, Some(g.hash()));
        // no stored block in the batch: everything is kept and the walk goes on below it
        let (kept, next) = cut_at_stored(vec![b.clone(), a.clone()], stored);
        assert_eq!((kept.len(), next), (2, Some(g.hash())));
        let (kept, next) = cut_at_stored(vec![b.clone()], stored);
        assert_eq!((kept.len(), next), (1, Some(a.hash())));
        // the origin itself already stored: nothing to keep
        let (kept, next) = cut_at_stored(vec![g.clone()], stored);
        assert_eq!((kept.len(), next), (0, Some(g.hash())));
    }

    #[test]
    fn a_resumed_job_walks_down_the_journaled_headers_and_reads_them_back() {
        let dir =
            std::env::temp_dir().join(format!("xone-engine-sync-resume-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let genesis = B256::from([1; 32]);
        let a = hdr(1, genesis, 1);
        let b = hdr(2, a.hash(), 2);
        let mut journal = Journal::new(&dir);
        journal.start(b.hash()).unwrap();
        journal.append(&[b.clone(), a.clone()]).unwrap();
        let j = Job::resumed(journal.load().unwrap());
        assert_eq!((j.target, j.cursor, j.tip), (b.hash(), b.hash(), None));
        let path = path_to_known(
            j.target,
            |h| j.parent_of(h, &journal),
            |h| h == genesis,
            j.headers.len().max(journal.index_len()),
        )
        .expect("connected");
        assert_eq!(path, vec![a.hash(), b.hash()]);
        // a resume does not keep every journaled hash in RAM; the sidecar still serves them
        assert!(!j.headers.contains_key(&a.hash()));
        assert_eq!(j.header(a.hash(), &journal).unwrap().hash(), a.hash());
        assert_eq!(j.header(b.hash(), &journal).unwrap().hash(), b.hash());
        assert!(j.header(genesis, &journal).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Hoodi core, a 20-header walk journaled above its genesis, and the next head above it.
    fn walked(
        name: &str,
    ) -> (
        std::path::PathBuf,
        Core,
        Journal,
        HashMap<B256, Header>,
        Header,
    ) {
        walked_n(name, 20)
    }

    /// `walked` with a walk of `n` headers.
    fn walked_n(
        name: &str,
        n: u64,
    ) -> (
        std::path::PathBuf,
        Core,
        Journal,
        HashMap<B256, Header>,
        Header,
    ) {
        let net = xone_chainspec::EthereumNetwork::Hoodi;
        let dir =
            std::env::temp_dir().join(format!("xone-engine-sync-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let core = Core::open(
            net.spec().unwrap(),
            &net.genesis().unwrap(),
            &dir.join("xone"),
            0,
        )
        .unwrap();
        let mut prev = core.head().1;
        let mut chain = HashMap::new();
        let mut newest_first = Vec::new();
        for i in 1..=n {
            let h = hdr(i, prev, i);
            prev = h.hash();
            chain.insert(prev, h.clone());
            newest_first.insert(0, h);
        }
        let mut journal = Journal::new(&dir);
        journal.start(prev).unwrap();
        journal.append(&newest_first).unwrap();
        let head = hdr(n + 1, prev, n + 1);
        chain.insert(head.hash(), head.clone());
        (dir, core, journal, chain, head)
    }

    /// Steps the job, answering each header request with the one header asked for, until the
    /// first body request. Returns the trace: `H` per header request, `B` for the body request.
    fn until_bodies(
        core: &Core,
        job: &mut Option<Job>,
        journal: &mut Journal,
        chain: &HashMap<B256, Header>,
    ) -> String {
        let mut trace = String::new();
        for _ in 0..200 {
            match prepare_step(core, job, journal, None) {
                StepPlan::FetchBodies(_) => return trace + "B",
                StepPlan::FetchHeaders(o) => {
                    trace.push('H');
                    let h = chain.get(&o).cloned().into_iter().collect();
                    record_headers(core, job.as_mut().unwrap(), journal, o, h, false).unwrap();
                }
                StepPlan::Done(_) => {}
            }
        }
        panic!("no body request after {trace}");
    }

    /// after a restart the journaled walk is not in the in-RAM map; a new head whose
    /// parent is the journaled target links to it instead of walking every header again.
    #[test]
    fn a_new_head_after_a_restart_links_to_the_journaled_walk() {
        let (dir, core, mut journal, chain, head) = walked("restart-tip");
        let mut job = resume(&core, &mut journal);
        assert!(job.is_some());
        assert_eq!(until_bodies(&core, &mut job, &mut journal, &chain), "B");
        core.engine_request_backfill(head.hash());
        let before = journal.index_len();
        assert_eq!(until_bodies(&core, &mut job, &mut journal, &chain), "HB");
        assert_eq!(journal.index_len(), before + 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// the same link when `spill` evicted the previous target from the in-RAM map.
    #[test]
    fn a_new_head_links_to_a_spilled_target() {
        let (dir, core, mut journal, chain, head) = walked("spill-tip");
        let r = journal.load().unwrap();
        let mut j = Job::new(r.target);
        j.keep_journaled(r.headers);
        let mut job = Some(j);
        assert_eq!(until_bodies(&core, &mut job, &mut journal, &chain), "B");
        core.engine_request_backfill(head.hash());
        assert!(matches!(
            prepare_step(&core, &mut job, &mut journal, None),
            StepPlan::FetchHeaders(o) if o == head.hash()
        ));
        let j = job.as_mut().unwrap();
        // `spill` evicts the old target once it is past the run front it keeps (a run longer
        // than BODY_BATCH * 4); this short run keeps it there, so evict it by hand
        j.spill(0);
        assert!(j.headers.remove(&head.parent_hash).is_some());
        record_headers(
            &core,
            j,
            &mut journal,
            head.hash(),
            vec![head.clone()],
            false,
        )
        .unwrap();
        assert_eq!(until_bodies(&core, &mut job, &mut journal, &chain), "B");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// While a new head links down, the run to the previous target is kept and then extended,
    /// not dropped and rebuilt from the whole index on every slot.
    #[test]
    fn a_new_head_keeps_the_run_while_it_links() {
        let (dir, core, mut journal, chain, head) = walked("keep-run");
        let mut job = resume(&core, &mut journal);
        assert_eq!(until_bodies(&core, &mut job, &mut journal, &chain), "B");
        let old = head.parent_hash;
        core.engine_request_backfill(head.hash());
        assert!(matches!(
            prepare_step(&core, &mut job, &mut journal, None),
            StepPlan::FetchHeaders(o) if o == head.hash()
        ));
        let (t, run) = job
            .as_ref()
            .unwrap()
            .path
            .clone()
            .expect("run kept while linking");
        assert_eq!((t, run.len()), (old, 20));
        let j = job.as_mut().unwrap();
        record_headers(
            &core,
            j,
            &mut journal,
            head.hash(),
            vec![head.clone()],
            false,
        )
        .unwrap();
        assert_eq!(until_bodies(&core, &mut job, &mut journal, &chain), "B");
        let (t, run) = job.as_ref().unwrap().path.clone().unwrap();
        assert_eq!(
            (t, run.len(), run.back()),
            (head.hash(), 21, Some(&head.hash()))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A new head on a sibling of the previous target meets the journaled walk below it: the
    /// run is rebuilt to the new head and leaves the old target out.
    #[test]
    fn a_sibling_head_links_below_the_journaled_target() {
        let (dir, core, mut journal, mut chain, head) = walked("sibling");
        let mut job = resume(&core, &mut journal);
        assert_eq!(until_bodies(&core, &mut job, &mut journal, &chain), "B");
        let old = head.parent_hash;
        let sib = hdr(20, chain[&old].parent_hash, 99);
        chain.insert(sib.hash(), sib.clone());
        core.engine_request_backfill(sib.hash());
        assert_eq!(until_bodies(&core, &mut job, &mut journal, &chain), "HB");
        let (t, run) = job.as_ref().unwrap().path.clone().unwrap();
        assert_eq!(
            (t, run.len(), run.back()),
            (sib.hash(), 20, Some(&sib.hash()))
        );
        assert!(!run.contains(&old));
        let _ = std::fs::remove_dir_all(&dir);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(16))]

        /// Property: for any walk length and any in-RAM cap, a spill keeps the map at the
        /// cap (apart from the entries the live walk pins) and the sidecar still resolves every
        /// parent and every header, so the walk is never bound by the cap.
        #[test]
        fn prop_a_spilled_walk_still_resolves_every_link(n in 6u64..60, cap in 0usize..40) {
            let dir = std::env::temp_dir()
                .join(format!("xone-engine-sync-prop-spill-{}-{n}-{cap}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let genesis = B256::from([1; 32]);
            let (mut prev, mut chain) = (genesis, Vec::new());
            for i in 1..=n {
                let h = hdr(i, prev, i);
                prev = h.hash();
                chain.push(h);
            }
            let tip = prev;
            let mut journal = Journal::new(&dir);
            journal.start(tip).unwrap();
            journal.append(&chain.iter().rev().cloned().collect::<Vec<_>>()).unwrap();
            journal.rebuild_sort().unwrap();
            let r = journal.load().unwrap();
            let mut job = Job::new(r.target);
            job.keep_journaled(r.headers);
            job.spill(cap);
            // target and cursor are pinned (both are the tip here)
            proptest::prop_assert!(job.headers.len() <= cap.max(1), "ram {} cap {cap}", job.headers.len());
            for h in &chain {
                proptest::prop_assert_eq!(job.parent_of(h.hash(), &journal), Some(h.parent_hash));
                proptest::prop_assert_eq!(job.header(h.hash(), &journal).unwrap().hash(), h.hash());
            }
            let path = path_to_known(tip, |h| job.parent_of(h, &journal), |h| h == genesis, n as usize)
                .expect("connected through the sidecar");
            proptest::prop_assert_eq!(path.len(), n as usize);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// Property: for any journaled walk, a restart (resume) or a spill that evicted the
        /// previous target, the next head links to the journaled walk with one header request and
        /// no re-walk.
        #[test]
        fn prop_a_new_head_never_rewalks_the_journaled_chain(n in 3u64..40, restart in proptest::bool::ANY) {
            let (dir, core, mut journal, chain, head) =
                walked_n(&format!("prop-tip-{n}-{restart}"), n);
            let mut job = if restart {
                resume(&core, &mut journal)
            } else {
                let r = journal.load().unwrap();
                let mut j = Job::new(r.target);
                j.keep_journaled(r.headers);
                Some(j)
            };
            proptest::prop_assert_eq!(until_bodies(&core, &mut job, &mut journal, &chain), "B");
            core.engine_request_backfill(head.hash());
            let before = journal.index_len();
            if !restart {
                // the previous target is evicted from the map, as `spill` may do on a long walk
                let j = job.as_mut().unwrap();
                j.headers.remove(&head.parent_hash);
            }
            proptest::prop_assert_eq!(until_bodies(&core, &mut job, &mut journal, &chain), "HB");
            proptest::prop_assert_eq!(journal.index_len(), before + 1);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_failing_peer_is_benched_and_the_other_is_asked() {
        let (a, b) = (PeerId::from([1; 64]), PeerId::from([2; 64]));
        let mut known = HashMap::from([(a, Peer::new(68)), (b, Peer::new(68))]);
        let t0 = Instant::now();
        let first = pick_at(&known, t0).unwrap();
        let other = if first == a { b } else { a };
        rate(&mut known, first, false, t0);
        assert_eq!(pick_at(&known, t0), Some(other));
        // both benched: nobody until the first bench ends
        rate(&mut known, other, false, t0);
        assert_eq!(pick_at(&known, t0), None);
        assert!(pick_at(&known, t0 + Duration::from_secs(11)).is_some());
        // an answer clears the failures and ranks the peer first
        rate(&mut known, other, true, t0);
        assert_eq!(pick_at(&known, t0 + Duration::from_secs(11)), Some(other));
        // failures in a row bench for longer, capped at 2 minutes
        for _ in 0..20 {
            rate(&mut known, first, false, t0);
        }
        assert_eq!(known[&first].benched, Some(t0 + Duration::from_secs(120)));
    }

    #[test]
    fn the_sender_of_a_refused_body_is_benched_and_another_peer_is_asked() {
        let (a, b) = (PeerId::from([1; 64]), PeerId::from([2; 64]));
        let mut known = HashMap::from([(a, Peer::new(68)), (b, Peer::new(68))]);
        let t0 = Instant::now();
        let sender = pick_at(&known, t0).unwrap();
        let other = if sender == a { b } else { a };
        let mut job = Job::new(B256::repeat_byte(1));
        let h = B256::repeat_byte(2);
        job.body_from.insert(h, sender);
        // nothing refused: nobody is benched
        bench_refused_sender(&mut job, &mut known);
        assert_eq!(pick_at(&known, t0), Some(sender));
        job.refused = Some(h);
        bench_refused_sender(&mut job, &mut known);
        assert!(job.refused.is_none() && job.body_from.is_empty());
        assert_eq!(pick_at(&known, Instant::now()), Some(other));
    }

    /// Live Hoodi run: a peer answered 26 of 32 bodies (its 2 MiB reply limit) and was dropped
    /// for a "body count mismatch"; with every peer dropped the run stopped at block 2817.
    #[test]
    fn a_short_body_reply_is_kept_and_only_an_oversized_one_drops_the_peer() {
        assert_eq!(body_reply(32, 26), BodyReply::Prefix);
        assert_eq!(body_reply(32, 32), BodyReply::Prefix);
        assert_eq!(body_reply(32, 0), BodyReply::Empty);
        assert_eq!(body_reply(32, 33), BodyReply::TooMany);
    }

    /// Live Hoodi run: a refused payload stayed in the side-header map, so the backfill took it
    /// as stored and every later block failed on an unknown parent.
    #[test]
    fn a_refused_payload_is_not_reported_as_stored() {
        let net = xone_chainspec::EthereumNetwork::Hoodi;
        let dir =
            std::env::temp_dir().join(format!("xone-engine-sync-refused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Core::open(
            net.spec().unwrap(),
            &net.genesis().unwrap(),
            &dir.join("xone"),
            0,
        )
        .unwrap();
        assert!(core.spec.ethereum_rules);
        let orphan = hdr(5, B256::from([7; 32]), 5);
        let hash = orphan.hash();
        assert!(core
            .engine_store_payload(orphan, Body::default(), 0)
            .is_err());
        assert!(!core.engine_has_block(hash));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// the payload a `newPayload` carried is served to the walk from memory, because a
    /// peer that holds only its ancestors has no header to give for it.
    #[test]
    fn an_unlinked_payload_is_kept_for_the_walk() {
        let net = xone_chainspec::EthereumNetwork::Hoodi;
        let dir =
            std::env::temp_dir().join(format!("xone-engine-sync-unlinked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Core::open(
            net.spec().unwrap(),
            &net.genesis().unwrap(),
            &dir.join("xone"),
            0,
        )
        .unwrap();
        let h = hdr(5, B256::from([7; 32]), 5);
        let hash = h.hash();
        assert!(core.engine_unlinked(hash).is_none());
        core.engine_stash_unlinked(h.clone(), Body::default());
        assert_eq!(core.engine_unlinked(hash).unwrap().0, h);
        // the backfill reads the stashed body; the Engine API (getPayloadBodiesByHash) does not
        assert!(core.engine_backfill_body(hash).is_some());
        assert!(core.engine_body(hash).is_none());
        assert!(!core.engine_has_block(hash));
        // a consensus refusal is recorded for the Engine API, a missing parent is not
        use xone_sync::chain::insert::InsertError as I;
        let parent = h.parent_hash;
        let err = |error| super::super::core::CoreError::Insert { number: 5, error };
        core.engine_note_refused(
            hash,
            parent,
            &err(I::GasUsed {
                header: 1,
                executed: 2,
            }),
        );
        core.engine_note_refused(hash, parent, &err(I::UnknownParent { number: 5, parent }));
        // a body a peer sent that does not match its header is the peer's fault, not the block's
        core.engine_note_refused(
            hash,
            parent,
            &err(I::Body(xone_consensus::verify::BodyError::UnclesNotAllowed)),
        );
        // a receipts root or bloom that execution disproves is the block's fault
        let (r, b) = (B256::from([0x51; 32]), B256::from([0x52; 32]));
        core.engine_note_refused(
            r,
            parent,
            &err(I::Body(
                xone_consensus::verify::BodyError::ReceiptRootMismatch {
                    header: B256::ZERO,
                    computed: B256::from([1; 32]),
                },
            )),
        );
        core.engine_note_refused(
            b,
            parent,
            &err(I::Body(xone_consensus::verify::BodyError::BloomMismatch {
                header: String::new(),
                computed: String::new(),
            })),
        );
        let got = core.take_engine_refused();
        assert_eq!(got.len(), 3);
        assert_eq!((got[0].0, got[0].1), (hash, parent));
        assert_eq!((got[1].0, got[2].0), (r, b));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn xdc_rules_start_no_engine_sync_and_leave_the_datadir_alone() {
        let net = xone_chainspec::Network::Apothem;
        let dir = std::env::temp_dir().join(format!("xone-engine-sync-xdc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core = std::sync::Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        assert!(!core.spec.ethereum_rules);
        let peers = Peers::new(
            xone_net::peers::Config::new("engine-sync-xdc", core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
        )
        .0;
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut svc = EngineSyncService::new(core.clone(), peers, rt.handle().clone());
        svc.start().unwrap();
        assert!(svc.task.is_none());
        assert!(!core.dir.join(super::super::engine_journal::FILE).exists());
        svc.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn accept_reverse_headers_checks_origin_and_parent_links() {
        let genesis = B256::from([1; 32]);
        let a = hdr(1, genesis, 1);
        let b = hdr(2, a.hash(), 2);
        let c = hdr(3, b.hash(), 3);
        let newest_first = vec![c.clone(), b.clone(), a.clone()];
        accept_reverse_headers(c.hash(), &newest_first).unwrap();
        assert!(accept_reverse_headers(b.hash(), &newest_first).is_err());
        let broken = vec![c.clone(), a];
        assert!(accept_reverse_headers(c.hash(), &broken).is_err());
    }

    #[test]
    fn path_to_known_returns_oldest_first_once_a_parent_is_known() {
        let genesis = B256::from([1; 32]);
        let a = hdr(1, genesis, 1);
        let b = hdr(2, a.hash(), 2);
        let c = hdr(3, b.hash(), 3);
        let mut headers = HashMap::new();
        for h in [a.clone(), b.clone(), c.clone()] {
            headers.insert(h.hash(), h);
        }
        // incomplete: genesis not marked known, and not in the map as a header we walk through
        let parent = |h: B256| headers.get(&h).map(|x: &Header| x.parent_hash);
        assert!(path_to_known(c.hash(), parent, |_| false, headers.len()).is_none());
        let path =
            path_to_known(c.hash(), parent, |h| h == genesis, headers.len()).expect("connected");
        assert_eq!(path, vec![a.hash(), b.hash(), c.hash()]);
        // already known: empty path
        let empty = path_to_known(c.hash(), parent, |h| h == c.hash(), headers.len()).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn extend_path_appends_a_descendant_head_and_refuses_a_fork() {
        let g = hdr(0, B256::ZERO, 0);
        let a = hdr(1, g.hash(), 1);
        let b = hdr(2, a.hash(), 2);
        let c = hdr(3, b.hash(), 3);
        let fork = hdr(2, a.hash(), 99);
        let headers: HashMap<B256, B256> = [&a, &b, &c, &fork]
            .iter()
            .map(|h| (h.hash(), h.parent_hash))
            .collect();
        let parent = |h: B256| headers.get(&h).copied();
        let mut run: VecDeque<B256> = VecDeque::from(vec![a.hash(), b.hash()]);
        assert!(extend_path(
            &mut run,
            b.hash(),
            c.hash(),
            parent,
            headers.len()
        ));
        assert_eq!(run, VecDeque::from(vec![a.hash(), b.hash(), c.hash()]));
        // the same target again adds nothing
        assert!(extend_path(
            &mut run,
            c.hash(),
            c.hash(),
            parent,
            headers.len()
        ));
        assert_eq!(run.len(), 3);
        // a head on another branch does not descend from the old target: left unchanged
        let mut run2: VecDeque<B256> = VecDeque::from(vec![a.hash(), b.hash()]);
        assert!(!extend_path(
            &mut run2,
            b.hash(),
            fork.hash(),
            parent,
            headers.len()
        ));
        assert_eq!(run2, VecDeque::from(vec![a.hash(), b.hash()]));
    }

    #[test]
    fn path_to_known_stops_at_a_mid_chain_parent() {
        let genesis = B256::from([1; 32]);
        let a = hdr(1, genesis, 1);
        let b = hdr(2, a.hash(), 2);
        let c = hdr(3, b.hash(), 3);
        let mut headers = HashMap::new();
        headers.insert(c.hash(), c.clone());
        headers.insert(b.hash(), b.clone());
        // a is "already stored"
        let parent = |h: B256| headers.get(&h).map(|x: &Header| x.parent_hash);
        let path =
            path_to_known(c.hash(), parent, |h| h == a.hash(), headers.len()).expect("connected");
        assert_eq!(path, vec![b.hash(), c.hash()]);
    }

    proptest::proptest! {
        /// Property: for any descending batch, stored position (or none, or only the
        /// parent) and local head, the cut keeps the headers above the first stored block, and
        /// with no stored hit it refuses a batch that reaches the local head's height.
        #[test]
        fn prop_cut_at_stored_with_floor_follows_the_model(
            top in 8u64..1000,
            len in 1usize..8,
            stored_at in proptest::option::of(0usize..9),
            local_head in 0u64..1010,
        ) {
            let mut batch: Vec<Header> = Vec::new();
            let mut parent_of_next = B256::ZERO;
            for k in (0..len).rev() {
                // build oldest first so each header links to the previous one
                let h = hdr(top - k as u64, parent_of_next, k as u64 + 1);
                parent_of_next = h.hash();
                batch.push(h);
            }
            batch.reverse();
            let stored_hash = stored_at.map(|i| match batch.get(i) {
                Some(h) => h.hash(),
                None => batch[len - 1].parent_hash,
            });
            let got = cut_at_stored_with_floor(batch.clone(), local_head, |h| Some(h) == stored_hash);
            let want = match stored_at {
                Some(i) if i < len => CutOutcome::Continue {
                    kept: batch[..i].to_vec(),
                    next: Some(batch[i].hash()),
                },
                Some(_) => CutOutcome::Continue {
                    kept: batch.clone(),
                    next: Some(batch[len - 1].parent_hash),
                },
                None => match batch.iter().find(|h| h.number <= local_head) {
                    Some(c) => CutOutcome::ForkBelowHead { number: c.number, hash: c.hash() },
                    None => CutOutcome::Continue {
                        kept: batch.clone(),
                        next: Some(batch[len - 1].parent_hash),
                    },
                },
            };
            proptest::prop_assert_eq!(got, want);
        }
    }

    #[test]
    fn cut_at_stored_with_floor_stops_on_fork_at_or_below_local_head() {
        let g = hdr(100, B256::ZERO, 1);
        let fork_a = hdr(100, B256::ZERO, 99);
        let fork_b = hdr(101, fork_a.hash(), 100);
        let fork_c = hdr(102, fork_b.hash(), 101);
        let stored = |h: B256| h == g.hash();

        // Batch crosses stored head on another branch: refuses to descend past local_head=100.
        assert_eq!(
            cut_at_stored_with_floor(
                vec![fork_c.clone(), fork_b.clone(), fork_a.clone()],
                100,
                stored
            ),
            CutOutcome::ForkBelowHead {
                number: 100,
                hash: fork_a.hash(),
            }
        );

        // Batch entirely above local_head without a stored hit continues walking.
        assert_eq!(
            cut_at_stored_with_floor(vec![fork_c.clone(), fork_b.clone()], 100, stored),
            CutOutcome::Continue {
                kept: vec![fork_c, fork_b],
                next: Some(fork_a.hash()),
            }
        );

        // Batch that hits stored head 100 connects cleanly even though 100 <= local_head.
        let child = hdr(101, g.hash(), 2);
        assert_eq!(
            cut_at_stored_with_floor(vec![child.clone(), g.clone()], 100, stored),
            CutOutcome::Continue {
                kept: vec![child],
                next: Some(g.hash()),
            }
        );
    }

    #[test]
    fn anchored_reopened_datadir_finds_anchor_and_executed_blocks_and_drops_stale_journal() {
        use alloy_primitives::{b256, Bytes, B64, U256};
        use xone_chainspec::EthereumNetwork;
        use xone_primitives::BlockNonce;
        use xone_sync::bootstrap::manifest::Side;
        use xone_sync::store::{Install, Record, StateRows};

        let dir =
            std::env::temp_dir().join(format!("xone-engine-sync-anchored-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let spec = EthereumNetwork::Hoodi.spec().unwrap();
        let genesis = EthereumNetwork::Hoodi.genesis().unwrap();
        let empty_root = b256!("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");
        let empty_ommers =
            b256!("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");

        let mut prev = b256!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let mut headers = Vec::new();
        let base_ts = 1_742_213_400u64;
        let first = 45u64;
        let pivot = 300u64;
        for n in first..=pivot {
            let h = Header {
                parent_hash: prev,
                uncle_hash: empty_ommers,
                gas_limit: 36_000_000,
                gas_used: 0,
                number: n,
                timestamp: base_ts + n * 12,
                difficulty: U256::ZERO,
                nonce: BlockNonce(B64::ZERO),
                state_root: empty_root,
                tx_root: empty_root,
                receipt_root: empty_root,
                base_fee: Some(U256::from(1_000_000_000u64)),
                withdrawals_hash: Some(empty_root),
                blob_gas_used: Some(0),
                excess_blob_gas: Some(0),
                parent_beacon_root: Some(B256::ZERO),
                // Hoodi is before Prague at these times: no requestsHash
                requests_hash: None,
                layout: xone_primitives::HeaderLayout::Ethereum,
                ..Header::default()
            };
            prev = h.hash();
            headers.push(h);
        }
        let pivot_hdr = headers.last().unwrap().clone();
        let records = headers[headers.len() - 2..]
            .iter()
            .cloned()
            .map(|h| Record {
                block: xone_sync::store::Block::new(h, Body::default()),
                receipts: vec![],
                diff: Default::default(),
                aux: Bytes::new(),
            })
            .collect();
        let anchor = crate::eth_install::eth_anchor(&spec, &pivot_hdr, 0);
        let install = Install {
            anchor: Bytes::from(anchor.encode()),
            headers: headers.clone(),
            records,
            state: StateRows::default(),
            preimages: vec![],
            retention: 256,
            rows_in_tables: false,
        };
        let side = Side {
            codes: Default::default(),
            signers: vec![],
            recents: Default::default(),
            gaps: Default::default(),
            header_gaps: Default::default(),
            signs: Default::default(),
        };
        let mut store = crate::services::store::open(&dir, 256, None, true).unwrap();
        crate::snapshot::install(
            &dir,
            &mut store,
            pivot,
            pivot_hdr.hash(),
            U256::ZERO,
            &side,
            install,
        )
        .unwrap();
        drop(store);

        // Open Core in minimal (anchored) mode, execute P+1..=H via Engine API, and reopen.
        let core = Core::open_full(spec.clone(), &genesis, &dir, 0, true, false, true).unwrap();
        assert_eq!(core.head(), (pivot, pivot_hdr.hash()));
        let mut parent_h = pivot_hdr.clone();
        let mut exec_headers = Vec::new();
        for n in (pivot + 1)..=(pivot + 3) {
            let h = Header {
                parent_hash: parent_h.hash(),
                uncle_hash: empty_ommers,
                gas_limit: parent_h.gas_limit,
                gas_used: 0,
                number: n,
                timestamp: parent_h.timestamp + 12,
                difficulty: U256::ZERO,
                nonce: BlockNonce(B64::ZERO),
                state_root: empty_root,
                tx_root: empty_root,
                receipt_root: empty_root,
                base_fee: Some(U256::from(xone_evm::basefee::eip1559_next_base_fee(
                    u64::try_from(parent_h.base_fee.unwrap()).unwrap(),
                    parent_h.gas_used,
                    parent_h.gas_limit,
                ))),
                withdrawals_hash: Some(empty_root),
                blob_gas_used: Some(0),
                excess_blob_gas: Some(0),
                parent_beacon_root: Some(B256::ZERO),
                // Hoodi is before Prague at these times: no requestsHash
                requests_hash: None,
                layout: xone_primitives::HeaderLayout::Ethereum,
                ..Header::default()
            };
            let hash = h.hash();
            core.engine_store_payload(
                h.clone(),
                Body {
                    withdrawals: Some(vec![]),
                    ..Body::default()
                },
                0,
            )
            .unwrap();
            core.engine_set_canonical(hash, 0).unwrap();
            parent_h = h.clone();
            exec_headers.push(h);
        }
        drop(core);

        let reopened = Core::open_full(spec, &genesis, &dir, 0, true, false, true).unwrap();
        assert_eq!(reopened.head(), (pivot + 3, exec_headers[2].hash()));
        assert!(reopened.engine_has_block(headers[0].hash()));
        assert!(reopened.engine_has_block(pivot_hdr.hash()));
        assert!(reopened.engine_has_block(exec_headers[2].hash()));

        // Reverse batch above H crossing H: cut_at_stored_with_floor must stop at H.
        let mut h_next = exec_headers[2].clone();
        let mut future = Vec::new();
        for n in (pivot + 4)..=(pivot + 6) {
            let mut f = h_next.clone();
            f.number = n;
            f.parent_hash = h_next.hash();
            f.timestamp += 12;
            h_next = f.clone();
            future.push(f);
        }
        let batch = vec![
            future[2].clone(),
            future[1].clone(),
            future[0].clone(),
            exec_headers[2].clone(),
            exec_headers[1].clone(),
        ];
        assert_eq!(
            cut_at_stored_with_floor(batch, reopened.head().0, |h| reopened.engine_has_block(h)),
            CutOutcome::Continue {
                kept: vec![future[2].clone(), future[1].clone(), future[0].clone()],
                next: Some(exec_headers[2].hash()),
            }
        );

        // Stale journal whose walk stopped below reopened.head().0 on another branch is dropped on resume.
        let mut journal = Journal::new(&dir);
        let stale_a = hdr(pivot - 10, B256::ZERO, 777);
        let stale_b = hdr(pivot + 10, stale_a.hash(), 778);
        journal.start(stale_b.hash()).unwrap();
        journal.append(&[stale_b, stale_a]).unwrap();
        assert!(resume(&reopened, &mut journal).is_none());
        assert!(journal.load().is_none());

        // Journal whose chain meets H is kept and resolves its parent_of chain via the sidecar.
        let mut j2 = Journal::new(&dir);
        j2.start(future[2].hash()).unwrap();
        j2.append(&[future[2].clone(), future[1].clone(), future[0].clone()])
            .unwrap();
        let job = resume(&reopened, &mut j2).expect("journal meets stored head H");
        assert_eq!(job.cursor, future[2].hash());
        assert!(job.parent_of(job.cursor, &j2).is_some());

        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Hive `Sync after 128 blocks`: the only peer connected before the service
    /// subscribed to peer events. The backfill must still ask it for the missing headers instead
    /// of waiting forever with no peer to pick.
    #[test]
    fn a_peer_connected_before_the_service_started_is_asked_for_headers() {
        use alloy_primitives::U256;
        use xone_net::eth::{codes, Status62};
        use xone_net::rlpx::{Cap, Conn, LocalHello};

        let net = xone_chainspec::EthereumNetwork::Hoodi;
        let dir = std::env::temp_dir().join(format!(
            "xone-engine-sync-early-peer-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let core = std::sync::Arc::new(
            Core::open(
                net.spec().unwrap(),
                &net.genesis().unwrap(),
                &dir.join("xone"),
                0,
            )
            .unwrap(),
        );
        assert!(core.spec.ethereum_rules);
        let (network_id, genesis) = (core.spec.chain_id, core.genesis);
        let peers = Peers::new(
            xone_net::peers::Config::new("engine-sync-early-peer", network_id, genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
        )
        .0;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        // the peer connects first, as the bootnode does at node start; `probe` sees its
        // `Connected` event go out before the service subscribes
        let mut probe = peers.subscribe();
        let fake_key = secp256k1::SecretKey::from_secret_bytes([2; 32]).unwrap();
        let (a, b) = tokio::io::duplex(64 * 1024);
        let node_id = peers.id();
        let (attached, fake) = rt.block_on(async {
            tokio::join!(peers.attach(a, None), async move {
                let mut conn = Conn::connect(
                    b,
                    fake_key,
                    node_id,
                    &LocalHello {
                        name: "fake".into(),
                        caps: vec![Cap::eth(101), Cap::eth(100)],
                    },
                )
                .await?;
                let status = alloy_rlp::encode(Status62 {
                    version: u32::try_from(conn.eth_version).unwrap(),
                    network_id,
                    td: U256::from(5),
                    head: genesis,
                    genesis,
                });
                conn.send(codes::STATUS, &status).await?;
                let (code, _) = conn.recv().await?;
                assert_eq!(code, codes::STATUS);
                Ok::<_, xone_net::NetError>(conn)
            })
        });
        attached.unwrap();
        let mut fake = fake.unwrap();
        assert_eq!(peers.snapshot().len(), 1);
        let connected_sent = rt.block_on(async {
            timeout(Duration::from_secs(10), async {
                while let Some(ev) = probe.recv().await {
                    if matches!(ev, Event::Connected { .. }) {
                        return true;
                    }
                }
                false
            })
            .await
        });
        assert_eq!(connected_sent, Ok(true));

        // then the service starts and the CL names a head this node does not have
        let mut svc = EngineSyncService::new(core.clone(), peers, rt.handle().clone());
        svc.start().unwrap();
        core.engine_request_backfill(B256::repeat_byte(0x77));

        let asked = rt.block_on(async {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                match timeout(left, fake.recv()).await {
                    Ok(Ok((code, _))) if code == codes::GET_BLOCK_HEADERS => return true,
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) | Err(_) => return false,
                }
            }
        });
        svc.stop();
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            asked,
            "the backfill never asked the peer that connected before it subscribed"
        );
    }
}
