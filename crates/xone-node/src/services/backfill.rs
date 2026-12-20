//! History backfill after snap sync.
//!
//! Downloads verified headers, bodies and receipts below the current manifest floors,
//! down to `--history.bodies-from` / `--history.receipts-from`. Uses [`Peers::subscribe`]
//! so the live follower keeps its own inflight and event queue.

use std::{collections::HashMap, time::Duration};

use tokio::{
    runtime::Handle,
    sync::{mpsc, watch},
    time::{timeout, Instant},
};
use xone_consensus::v2::epoch_switch;
use xone_consensus::verify::Body;
use xone_db::mdbx::T;
use xone_net::{
    eth::{GetHeaders, Message, Origin},
    peers::{Event, Peers},
    rlpx::PeerId,
};
use xone_primitives::Header;
use xone_sync::stages::backfill::{
    next_range, require_contiguous, verify_bodies, verify_header_chain, verify_receipts, BATCH,
};
use xone_sync::store::Store;

use super::{
    chain::to_body,
    core::Core,
    hist::{switch_of_row, switch_row, Switch},
    snapsync::receipts_of,
};
use crate::lifecycle::{Service, ServiceError};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE: Duration = Duration::from_secs(5);
/// Request ids are in a high band so an eth/101 follower cannot match them.
const ID_BASE: u64 = 1 << 40;

pub struct BackfillService {
    core: std::sync::Arc<Core>,
    peers: Peers,
    rt: Handle,
    bodies_from: Option<u64>,
    receipts_from: Option<u64>,
    stop: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl BackfillService {
    pub fn new(
        core: std::sync::Arc<Core>,
        peers: Peers,
        rt: Handle,
        bodies_from: Option<u64>,
        receipts_from: Option<u64>,
    ) -> Self {
        let (stop, _) = watch::channel(false);
        // under `--history.pre-merge=drop` peers are never asked for the blocks the node
        // prunes (and advertises as not served): the barrier is at least the merge block
        let floor = core.pre_merge_floor;
        Self {
            bodies_from: above_floor(bodies_from, floor),
            receipts_from: above_floor(receipts_from, floor),
            core,
            peers,
            rt,
            stop,
            task: None,
        }
    }
}

impl Service for BackfillService {
    fn name(&self) -> &str {
        "backfill"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        if self.bodies_from.is_none() && self.receipts_from.is_none() {
            return Ok(());
        }
        let events = self.peers.subscribe();
        let mut stop = self.stop.subscribe();
        let core = self.core.clone();
        let peers = self.peers.clone();
        let bodies_from = self.bodies_from;
        let receipts_from = self.receipts_from;
        self.task = Some(self.rt.spawn(async move {
            run(core, peers, events, bodies_from, receipts_from, &mut stop).await;
        }));
        eprintln!(
            "backfill: bodies-from {:?} receipts-from {:?}",
            self.bodies_from, self.receipts_from
        );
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
    /// set aside until then after a timeout or a short answer.
    aside: Option<Instant>,
}

/// how long a peer that timed out or answered short is not picked.
const ASIDE: Duration = Duration::from_secs(60);

async fn run(
    core: std::sync::Arc<Core>,
    peers: Peers,
    mut events: mpsc::Receiver<Event>,
    bodies_from: Option<u64>,
    receipts_from: Option<u64>,
    stop: &mut watch::Receiver<bool>,
) {
    // peers connected before `start` subscribed sent their `Connected` event to no one
    let mut known = connected(&peers);
    let mut next_id = ID_BASE;
    let mut last_err = Instant::now() - Duration::from_secs(60);
    loop {
        if *stop.borrow() {
            return;
        }
        // drain events so a stalled loop still drops disconnected peers
        while let Ok(ev) = events.try_recv() {
            note(&mut known, ev);
        }
        match step(
            &core,
            &peers,
            &mut events,
            &mut known,
            &mut next_id,
            bodies_from,
            receipts_from,
            stop,
        )
        .await
        {
            Step::Done => {
                tokio::select! {
                    _ = stop.changed() => return,
                    ev = events.recv() => {
                        if let Some(ev) = ev { note(&mut known, ev); } else { return; }
                    }
                }
            }
            Step::Wait => {
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = tokio::time::sleep(IDLE) => {}
                    ev = events.recv() => {
                        if let Some(ev) = ev { note(&mut known, ev); } else { return; }
                    }
                }
            }
            Step::Err(e) => {
                if last_err.elapsed() > Duration::from_secs(10) {
                    eprintln!("backfill: {e}");
                    last_err = Instant::now();
                }
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = tokio::time::sleep(IDLE) => {}
                    ev = events.recv() => {
                        if let Some(ev) = ev { note(&mut known, ev); } else { return; }
                    }
                }
            }
        }
    }
}

enum Step {
    Done,
    Wait,
    Err(String),
}

/// The peers connected now, none set aside.
fn connected(peers: &Peers) -> HashMap<PeerId, Peer> {
    peers
        .snapshot()
        .into_iter()
        .map(|p| {
            (
                p.id,
                Peer {
                    version: p.eth_version,
                    aside: None,
                },
            )
        })
        .collect()
}

fn note(known: &mut HashMap<PeerId, Peer>, ev: Event) {
    match ev {
        Event::Connected { peer, version, .. } => {
            known.insert(
                peer,
                Peer {
                    version,
                    aside: None,
                },
            );
        }
        Event::Disconnected { peer } => {
            known.remove(&peer);
        }
        Event::Message { .. } => {}
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "the step borrows the loop's own state piecewise; a struct would only rename the fields"
)]
async fn step(
    core: &Core,
    peers: &Peers,
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    next_id: &mut u64,
    bodies_from: Option<u64>,
    receipts_from: Option<u64>,
    stop: &mut watch::Receiver<bool>,
) -> Step {
    let Some((h0, b0, r0)) = floors(core) else {
        return Step::Wait;
    };
    let body_barrier = bodies_from.unwrap_or(b0);
    let rec_barrier = receipts_from.unwrap_or(r0);
    // headers must accompany any class we lower
    let barrier = body_barrier.min(rec_barrier).min(h0);
    let first = h0.min(b0).min(r0);
    let Some((from, to)) = next_range(first, barrier, BATCH) else {
        return Step::Done;
    };
    let Some(held) = header_at(core, to + 1) else {
        return Step::Err(format!("no stored header for block {}", to + 1));
    };
    let Some(peer) = pick(known, Instant::now(), 101) else {
        return Step::Wait;
    };
    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    let amount = to - from + 1;
    if peers
        .send(
            &peer,
            Message::GetBlockHeaders {
                id: Some(id),
                query: GetHeaders {
                    origin: Origin::Number(to),
                    amount,
                    skip: 0,
                    reverse: true,
                },
            },
        )
        .is_err()
    {
        return Step::Wait;
    }
    let headers = match wait_headers(events, known, &peer, id, amount, stop).await {
        Ok(h) => h,
        Err(e) => return set_aside(known, peer, e),
    };
    if let Err(e) = verify_header_chain(&held, &headers) {
        drop_peer(peers, known, peer, &e.to_string());
        return Step::Err(e.to_string());
    }
    if let Err(e) = require_contiguous(&headers, first) {
        drop_peer(peers, known, peer, &e.to_string());
        return Step::Err(e.to_string());
    }
    let hashes: Vec<_> = headers.iter().map(|h| h.hash()).collect();
    let id_b = *next_id;
    *next_id = next_id.saturating_add(1);
    if peers
        .send(
            &peer,
            Message::GetBlockBodies {
                id: Some(id_b),
                hashes: hashes.clone(),
            },
        )
        .is_err()
    {
        return Step::Wait;
    }
    let raw_bodies = match wait_bodies(events, known, &peer, id_b, hashes.len(), stop).await {
        Ok(b) => b,
        Err(e) => return set_aside(known, peer, e),
    };
    let bodies: Vec<Body> = raw_bodies.into_iter().map(|b| to_body(b).0).collect();
    if let Err(e) = verify_bodies(&core.spec, &headers, &bodies) {
        drop_peer(peers, known, peer, &e.to_string());
        return Step::Err(e.to_string());
    }
    let id_r = *next_id;
    *next_id = next_id.saturating_add(1);
    if peers
        .send(
            &peer,
            Message::GetReceipts {
                id: Some(id_r),
                first_index: 0,
                hashes,
            },
        )
        .is_err()
    {
        return Step::Wait;
    }
    let raw_recs = match wait_receipts(events, known, &peer, id_r, headers.len(), stop).await {
        Ok(r) => r,
        Err(e) => return set_aside(known, peer, e),
    };
    let mut receipts = Vec::with_capacity(raw_recs.len());
    for r in &raw_recs {
        match receipts_of(r) {
            Ok(v) => receipts.push(v),
            Err(e) => {
                drop_peer(peers, known, peer, &e.to_string());
                return Step::Err(format!("receipts decode: {e}"));
            }
        }
    }
    if let Err(e) = verify_receipts(&core.spec, &headers, &bodies, &receipts) {
        drop_peer(peers, known, peer, &e.to_string());
        return Step::Err(e.to_string());
    }
    let body_rows: Vec<(u64, Body)> = headers
        .iter()
        .zip(bodies)
        .map(|(h, b)| (h.number, b))
        .collect();
    let rec_rows: Vec<(u64, Vec<alloy_primitives::Bytes>)> = headers
        .iter()
        .zip(receipts)
        .map(|(h, r)| (h.number, r))
        .collect();
    // skip a class already at or below the barrier
    let body_rows = if b0 > body_barrier { body_rows } else { vec![] };
    let rec_rows = if r0 > rec_barrier { rec_rows } else { vec![] };
    let r = core
        .chain
        .with_store_mut(|s| s.backfill_history(&headers, &body_rows, &rec_rows));
    match r {
        Ok(()) => {
            eprintln!("backfill: stored {from}..={to}");
            Step::Wait
        }
        Err(e) => Step::Err(e.to_string()),
    }
}

/// Headers asked for in one reverse request (geth serves at most 1024).
const EPOCH_BATCH: u64 = 1024;
/// Pause between two batches: the index is a background job, never in the way of the live follower.
const EPOCH_PAUSE: Duration = Duration::from_millis(100);

/// Epoch-switch index below a snap pivot. A snap-synced node holds no header below its pivot, so
/// `XDPoS_getBlockInfoByEpochNum` of an older epoch has no row. This walks headers down from a trusted
/// one (the first stored header, or the lowest `ConsensusEpoch` row of an earlier run), checks the
/// parent-hash chain, and writes the row of every switch it finds. No block is executed and the headers
/// are not stored: only the 48-byte rows are.
pub struct EpochBackfillService {
    core: std::sync::Arc<Core>,
    peers: Peers,
    rt: Handle,
    stop: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl EpochBackfillService {
    pub fn new(core: std::sync::Arc<Core>, peers: Peers, rt: Handle) -> Self {
        let (stop, _) = watch::channel(false);
        Self {
            core,
            peers,
            rt,
            stop,
            task: None,
        }
    }
}

impl Service for EpochBackfillService {
    fn name(&self) -> &str {
        "epoch-backfill"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let (events, mut stop) = (self.peers.subscribe(), self.stop.subscribe());
        let (core, peers) = (self.core.clone(), self.peers.clone());
        self.task = Some(self.rt.spawn(async move {
            epoch_run(core, peers, events, &mut stop).await;
        }));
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

/// The `ConsensusEpoch` rows full import would write for `headers`: one per header that
/// [`epoch_switch::of_header`] calls a switch, built the way `History` builds the row.
pub(crate) fn switch_rows(
    spec: &xone_chainspec::ChainSpec,
    headers: &[Header],
) -> Vec<(u64, Vec<u8>)> {
    let Some(v2) = spec.xdpos.v2.as_ref() else {
        return Vec::new();
    };
    headers
        .iter()
        .filter(|h| h.number >= v2.switch_block)
        .filter_map(|h| {
            let (is_switch, epoch) = epoch_switch::of_header(v2, spec.xdpos.epoch, h).ok()?;
            is_switch.then(|| {
                let round = h.extra_fields_v2().map_or(0, |f| f.round);
                let w = Switch {
                    number: h.number,
                    hash: h.hash(),
                    round,
                    epoch,
                };
                (h.number, switch_row(&w))
            })
        })
        .collect()
}

enum Out {
    Done,
    More(String),
    Wait(&'static str),
    Err(String),
}

async fn epoch_run(
    core: std::sync::Arc<Core>,
    peers: Peers,
    mut events: mpsc::Receiver<Event>,
    stop: &mut watch::Receiver<bool>,
) {
    // peers connected before `start` subscribed sent their `Connected` event to no one
    let mut known = connected(&peers);
    let mut next_id = ID_BASE + (1 << 30);
    let mut anchor = None;
    let mut last_err = Instant::now() - Duration::from_secs(60);
    loop {
        if *stop.borrow() {
            return;
        }
        while let Ok(ev) = events.try_recv() {
            note(&mut known, ev);
        }
        let pause = match epoch_step(
            &core,
            &peers,
            &mut events,
            &mut known,
            &mut next_id,
            &mut anchor,
            stop,
        )
        .await
        {
            Out::Done => {
                eprintln!("epoch-backfill: done");
                return;
            }
            Out::More(line) => {
                eprintln!("{line}");
                EPOCH_PAUSE
            }
            Out::Wait(why) => {
                if last_err.elapsed() > Duration::from_secs(30) {
                    eprintln!("epoch-backfill: waiting, {why}");
                    last_err = Instant::now();
                }
                IDLE
            }
            Out::Err(e) => {
                if last_err.elapsed() > Duration::from_secs(10) {
                    eprintln!("epoch-backfill: {e}");
                    last_err = Instant::now();
                }
                IDLE
            }
        };
        tokio::select! {
            _ = stop.changed() => return,
            _ = tokio::time::sleep(pause) => {}
            ev = events.recv() => {
                if let Some(ev) = ev { note(&mut known, ev); } else { return; }
            }
        }
    }
}

/// The trusted header to walk down from: the lowest `ConsensusEpoch` row below the first stored header
/// (written by an earlier run from a verified chain), else the first stored header.
fn epoch_anchor(core: &Core, h0: u64) -> Option<(u64, alloy_primitives::B256)> {
    let row = core
        .hist
        .read()
        .src
        .as_ref()
        .and_then(|s| s.rows(T::ConsensusEpoch).ok())
        .and_then(|r| r.into_iter().next())
        .filter(|(n, _)| *n < h0)
        .and_then(|(n, r)| switch_of_row(n, &r));
    match row {
        Some(w) => Some((w.number, w.hash)),
        None => header_at(core, h0).map(|h| (h0, h.hash())),
    }
}

async fn epoch_step(
    core: &Core,
    peers: &Peers,
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    next_id: &mut u64,
    anchor: &mut Option<(u64, alloy_primitives::B256)>,
    stop: &mut watch::Receiver<bool>,
) -> Out {
    let Some(v2) = core.spec.xdpos.v2.as_ref() else {
        return Out::Done;
    };
    if anchor.is_none() {
        let Some((h0, _, _)) = floors(core) else {
            return Out::Wait("no manifest yet");
        };
        let first = core
            .hist
            .read()
            .src
            .as_ref()
            .and_then(|s| s.rows(T::ConsensusEpoch).ok())
            .and_then(|r| r.first().map(|(n, _)| *n));
        if first.is_none_or(|n| n >= h0) {
            let rows = gap_rows(core, h0, first);
            let put = core.chain.with_store_mut(|s| {
                rows.iter()
                    .try_for_each(|(n, r)| s.put_consensus(T::ConsensusEpoch, *n, r))
            });
            if let Err(e) = put {
                return Out::Err(e.to_string());
            }
        }
        *anchor = epoch_anchor(core, h0);
    }
    let Some((num, hash)) = *anchor else {
        return Out::Wait("no anchor header");
    };
    if num <= v2.switch_block {
        return Out::Done;
    }
    let Some(peer) = pick(known, Instant::now(), 100) else {
        return Out::Wait("no eth/100 or eth/101 peer");
    };
    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    let query = GetHeaders {
        origin: Origin::Hash(hash),
        amount: EPOCH_BATCH,
        skip: 0,
        reverse: true,
    };
    if peers
        .send(
            &peer,
            Message::GetBlockHeaders {
                id: (known.get(&peer).is_none_or(|p| p.version >= 101)).then_some(id),
                query,
            },
        )
        .is_err()
    {
        return Out::Wait("peer refused the request");
    }
    let got = wait_msg(events, known, &peer, id, stop, |m| match m {
        Message::BlockHeaders { headers, .. } => Some(headers.clone()),
        _ => None,
    })
    .await;
    let headers = match got {
        Ok(h) => h,
        Err(e) => return into_out(set_aside(known, peer, e)),
    };
    // newest first from the anchor, linked by parent hash: nothing is trusted but the anchor
    if let Err(e) = super::engine_sync::accept_reverse_headers(hash, &headers) {
        drop_peer(peers, known, peer, &e);
        return Out::Err(e);
    }
    if headers.len() < 2 {
        return into_out(set_aside(known, peer, "no header below the anchor".into()));
    }
    match apply_reply(core, hash, &headers) {
        Ok((a, line)) => {
            *anchor = Some(a);
            Out::More(line)
        }
        Err(Bad::Peer(e)) => {
            drop_peer(peers, known, peer, &e);
            Out::Err(e)
        }
        Err(Bad::Local(e)) => Out::Err(e),
    }
}

enum Bad {
    Peer(String),
    Local(String),
}

/// A reply to the reverse request from `anchor`: refused whole when it does not link to the anchor
/// by parent hash, else its switch rows are written and the oldest header is the next anchor.
fn apply_reply(
    core: &Core,
    anchor: alloy_primitives::B256,
    headers: &[Header],
) -> Result<((u64, alloy_primitives::B256), String), Bad> {
    super::engine_sync::accept_reverse_headers(anchor, headers).map_err(Bad::Peer)?;
    let rows = switch_rows(&core.spec, headers);
    core.chain
        .with_store_mut(|s| {
            rows.iter()
                .try_for_each(|(n, r)| s.put_consensus(T::ConsensusEpoch, *n, r))
        })
        .map_err(|e| Bad::Local(e.to_string()))?;
    let oldest = &headers[headers.len() - 1];
    let span = match (rows.last(), rows.first()) {
        (Some((lo, r)), Some((hi, _))) => format!(
            "rows {lo}..{hi}, epoch {}",
            switch_of_row(*lo, r).map_or(0, |w| w.epoch)
        ),
        _ => "no switch rows".into(),
    };
    Ok((
        (oldest.number, oldest.hash()),
        format!("epoch-backfill: {span}, anchor block {}", oldest.number),
    ))
}

/// The switches among the stored headers from `h0` up to the first `ConsensusEpoch` row: the window
/// the snap install kept, which the walk below `h0` never sees.
fn gap_rows(core: &Core, h0: u64, first_row: Option<u64>) -> Vec<(u64, Vec<u8>)> {
    let end = first_row.unwrap_or(u64::MAX);
    let headers: Vec<Header> = (h0..end).map_while(|n| header_at(core, n)).collect();
    switch_rows(&core.spec, &headers)
}

fn into_out(s: Step) -> Out {
    match s {
        Step::Err(e) => Out::Err(e),
        Step::Wait => Out::Wait("no eth/101 peer or no manifest"),
        Step::Done => Out::Done,
    }
}

fn floors(core: &Core) -> Option<(u64, u64, u64)> {
    core.chain.with_store(|s| match s.scan().manifest {
        xone_db::ManifestState::Ok(m) => Some((
            m.entries[0].first_block,
            m.entries[1].first_block,
            m.entries[2].first_block,
        )),
        _ => None,
    })
}

fn header_at(core: &Core, n: u64) -> Option<Header> {
    core.chain.with_store(|s| {
        let h = s.canonical_hash(n)?;
        s.header(h)
    })
}

/// a peer of at least `min_version` that is not set aside. eth/101 carries request ids the follower cannot
/// steal; an eth/100 reply has none, so `wait_msg` takes the peer's next id-less reply of the kind (the
/// epoch walk checks the hash chain, so a stolen or wrong reply is refused). A peer that
/// timed out or answered short is set aside for [`ASIDE`], so the next request goes to another peer.
fn pick(known: &HashMap<PeerId, Peer>, now: Instant, min_version: u64) -> Option<PeerId> {
    known
        .iter()
        .filter(|(_, p)| p.version >= min_version && p.aside.is_none_or(|t| t <= now))
        .min_by_key(|(id, _)| *id)
        .map(|(id, _)| *id)
}

/// a timeout or a short answer sets the peer aside (the peer stays connected; the follower still uses it).
fn set_aside(known: &mut HashMap<PeerId, Peer>, peer: PeerId, why: String) -> Step {
    if why != "stopped" {
        if let Some(p) = known.get_mut(&peer) {
            p.aside = Some(Instant::now() + ASIDE);
        }
    }
    Step::Err(why)
}

fn drop_peer(peers: &Peers, known: &mut HashMap<PeerId, Peer>, peer: PeerId, why: &str) {
    eprintln!("backfill: dropping peer after {why}");
    let _ = peers.ban(peer);
    known.remove(&peer);
}

async fn wait_headers(
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    peer: &PeerId,
    id: u64,
    amount: u64,
    stop: &mut watch::Receiver<bool>,
) -> Result<Vec<Header>, String> {
    let ev = wait_msg(events, known, peer, id, stop, |m| match m {
        Message::BlockHeaders { headers, .. } => Some(headers.clone()),
        _ => None,
    })
    .await?;
    let mut headers = ev;
    // reverse request arrives newest-first
    if headers.len() >= 2 && headers[0].number > headers[headers.len() - 1].number {
        headers.reverse();
    }
    if headers.len() as u64 != amount {
        return Err(format!("got {} headers, wanted {amount}", headers.len()));
    }
    Ok(headers)
}

async fn wait_bodies(
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    peer: &PeerId,
    id: u64,
    n: usize,
    stop: &mut watch::Receiver<bool>,
) -> Result<Vec<xone_net::eth::BlockBody>, String> {
    let bodies = wait_msg(events, known, peer, id, stop, |m| match m {
        Message::BlockBodies { bodies, .. } => Some(bodies.clone()),
        _ => None,
    })
    .await?;
    if bodies.len() != n {
        return Err(format!("got {} bodies, wanted {n}", bodies.len()));
    }
    Ok(bodies)
}

async fn wait_receipts(
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    peer: &PeerId,
    id: u64,
    n: usize,
    stop: &mut watch::Receiver<bool>,
) -> Result<Vec<xone_net::eth::Raw>, String> {
    let recs = wait_msg(events, known, peer, id, stop, |m| match m {
        Message::Receipts { per_block, .. } => Some(per_block.clone()),
        _ => None,
    })
    .await?;
    if recs.len() != n {
        return Err(format!("got {} receipt lists, wanted {n}", recs.len()));
    }
    Ok(recs)
}

async fn wait_msg<T>(
    events: &mut mpsc::Receiver<Event>,
    known: &mut HashMap<PeerId, Peer>,
    peer: &PeerId,
    id: u64,
    stop: &mut watch::Receiver<bool>,
    take: impl Fn(&Message) -> Option<T>,
) -> Result<T, String> {
    // an eth/100 peer answers without an id
    let id = known
        .get(peer)
        .is_none_or(|p| p.version >= 101)
        .then_some(id);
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
                        if msg_id(&msg) == id {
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
        Message::BlockHeaders { id, .. }
        | Message::BlockBodies { id, .. }
        | Message::Receipts { id, .. } => *id,
        _ => None,
    }
}

#[cfg(test)]
mod peer_pick_tests {
    use super::*;

    fn peer(version: u64) -> Peer {
        Peer {
            version,
            aside: None,
        }
    }

    #[test]
    fn a_silent_peer_is_set_aside_and_the_next_request_goes_to_another() {
        // two eth/101 peers, the first (lowest id) never answers
        let (a, b) = (PeerId::from([1u8; 64]), PeerId::from([2u8; 64]));
        let mut known = HashMap::from([(a, peer(101)), (b, peer(101))]);
        let now = Instant::now();
        assert_eq!(pick(&known, now, 101), Some(a));
        assert!(matches!(
            set_aside(&mut known, a, "request timed out".into()),
            Step::Err(_)
        ));
        assert_eq!(pick(&known, Instant::now(), 101), Some(b));
        // after the aside period the first peer can be picked again
        assert_eq!(
            pick(&known, Instant::now() + ASIDE + Duration::from_secs(1), 101),
            Some(a)
        );
        // a stop is not the peer's fault
        let mut known = HashMap::from([(a, peer(101))]);
        let _ = set_aside(&mut known, a, "stopped".into());
        assert_eq!(pick(&known, Instant::now(), 101), Some(a));
    }

    #[test]
    fn an_eth100_peer_is_picked_for_the_epoch_walk_only() {
        let a = PeerId::from([1u8; 64]);
        let known = HashMap::from([(a, peer(100))]);
        assert_eq!(pick(&known, Instant::now(), 101), None);
        assert_eq!(pick(&known, Instant::now(), 100), Some(a));
    }

    /// An id-less eth/100 reply is taken from an eth/100 peer, an id'd one from an eth/101 peer, and
    /// the same chain gives the same rows either way.
    #[tokio::test]
    async fn an_eth100_reply_is_accepted_like_an_eth101_one() {
        let (a, b) = (PeerId::from([1u8; 64]), PeerId::from([2u8; 64]));
        let mut known = HashMap::from([(a, peer(100)), (b, peer(101))]);
        let hs = vec![Header::default()];
        let (tx, mut rx) = mpsc::channel(4);
        let (_stop_tx, mut stop) = watch::channel(false);
        let reply = |peer, id| Event::Message {
            peer,
            msg: Message::BlockHeaders {
                id,
                headers: hs.clone(),
            },
            held: Default::default(),
        };
        let take = |m: &Message| match m {
            Message::BlockHeaders { headers, .. } => Some(headers.clone()),
            _ => None,
        };
        tx.send(reply(a, None)).await.unwrap();
        let got100 = wait_msg(&mut rx, &mut known, &a, 7, &mut stop, take).await;
        tx.send(reply(b, Some(7))).await.unwrap();
        let got101 = wait_msg(&mut rx, &mut known, &b, 7, &mut stop, take).await;
        assert_eq!(got100, Ok(hs.clone()));
        assert_eq!(got101, Ok(hs));
    }
}

/// The backfill barrier `from`, raised to the first block the node keeps (`floor`, 0 for none).
fn above_floor(from: Option<u64>, floor: u64) -> Option<u64> {
    from.map(|f| f.max(floor))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::core::Opts;
    use xone_chainspec::{EthereumNetwork, Network};

    fn service(
        spec: xone_chainspec::ChainSpec,
        g: &xone_chainspec::Genesis,
        tag: &str,
    ) -> BackfillService {
        let dir = std::env::temp_dir().join(format!("xone-backfill-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let opts = Opts {
            pre_merge_drop: true,
            ..Opts::default()
        };
        let core =
            std::sync::Arc::new(Core::open_opts(spec, g, &dir.join("xone"), 0, opts).unwrap());
        let peers = Peers::new(
            xone_net::peers::Config::new("backfill", core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
        )
        .0;
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        BackfillService::new(core, peers, rt.handle().clone(), Some(0), Some(7))
    }

    #[test]
    fn a_pre_merge_drop_never_asks_peers_for_the_pruned_blocks() {
        let net = EthereumNetwork::Mainnet;
        let s = service(net.spec().unwrap(), &net.genesis().unwrap(), "eth");
        let merge = xone_chainspec::merge_block(&s.core.spec);
        assert!(merge > 15_000_000, "{merge}");
        assert_eq!((s.bodies_from, s.receipts_from), (Some(merge), Some(merge)));
        // XDC ignores the flag: the barriers stay as given
        let x = Network::Apothem;
        let s = service(x.spec(), &x.genesis().unwrap(), "xdc");
        assert_eq!((s.bodies_from, s.receipts_from), (Some(0), Some(7)));
        assert_eq!(above_floor(None, merge), None);
        assert_eq!(above_floor(Some(merge + 5), merge), Some(merge + 5));
    }

    /// The rows of a synthetic header chain are the switches a full import records (round rule), and
    /// the stored row reads back as the same switch.
    #[test]
    fn switch_rows_are_the_switches_import_would_write() {
        use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};
        let mut spec = Network::Apothem.spec();
        spec.xdpos.epoch = 10;
        let v2 = spec.xdpos.v2.as_mut().unwrap();
        v2.switch_block = 3;
        v2.switch_epoch = 0;
        let chain: Vec<Header> = (3..=45u64)
            .map(|n| Header {
                number: n,
                extra_data: ExtraFieldsV2 {
                    round: n,
                    quorum_cert: QuorumCert {
                        proposed_block_info: BlockInfo {
                            hash: alloy_primitives::B256::ZERO,
                            round: n - 1,
                            number: n - 1,
                        },
                        signatures: vec![],
                        gap_number: 0,
                    },
                }
                .encode_extra()
                .into(),
                ..Header::default()
            })
            .collect();
        let rows = switch_rows(&spec, &chain);
        // the V2 switch block, the first V2 block (its QC is that block), then each round multiple of 10
        assert_eq!(
            rows.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            [3, 4, 10, 20, 30, 40]
        );
        let w = switch_of_row(20, &rows[3].1).unwrap();
        assert_eq!((w.hash, w.round, w.epoch), (chain[17].hash(), 20, 2));
    }

    /// A reply whose parent link is broken is refused and nothing is written; a good one writes the
    /// switch rows and the oldest header becomes the anchor.
    #[test]
    fn a_reply_is_checked_before_its_rows_are_written() {
        use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};
        let x = Network::Apothem;
        let s = service(x.spec(), &x.genesis().unwrap(), "reply");
        let sb = s.core.spec.xdpos.v2.as_ref().unwrap().switch_block;
        let mut parent = alloy_primitives::B256::ZERO;
        let mut chain: Vec<Header> = Vec::new();
        for n in sb..=sb + 1800 {
            let round = n - sb + 900;
            let h = Header {
                number: n,
                parent_hash: parent,
                extra_data: ExtraFieldsV2 {
                    round,
                    quorum_cert: QuorumCert {
                        proposed_block_info: BlockInfo {
                            hash: alloy_primitives::B256::ZERO,
                            round: round - 1,
                            number: n - 1,
                        },
                        signatures: vec![],
                        gap_number: 0,
                    },
                }
                .encode_extra()
                .into(),
                ..Header::default()
            };
            parent = h.hash();
            chain.push(h);
        }
        chain.reverse(); // newest first, as a reverse request answers
        let rows = |c: &Core| {
            c.chain
                .with_store(|st| st.reader().rows(T::ConsensusEpoch))
                .unwrap()
                .iter()
                .map(|(n, _)| *n)
                .collect::<Vec<_>>()
        };
        let anchor = chain[0].hash();
        let mut broken = chain.clone();
        broken[5].parent_hash = alloy_primitives::B256::repeat_byte(9);
        assert!(matches!(
            apply_reply(&s.core, anchor, &broken),
            Err(Bad::Peer(_))
        ));
        assert!(rows(&s.core).is_empty(), "nothing written");
        let ((n, h), line) = apply_reply(&s.core, anchor, &chain).ok().unwrap();
        assert!(line.contains("anchor block"), "{line}");
        assert_eq!((n, h), (sb, chain[1800].hash()));
        assert_eq!(rows(&s.core), [sb, sb + 1, sb + 900, sb + 1800]);
    }
}
