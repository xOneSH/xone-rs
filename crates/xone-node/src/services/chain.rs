//! The `chain` service: a minimal live-follow driver over `xone-net` that the staged import pipeline replaces.
//!
//! It keeps no schedule of its own. The best peer by TD rank is asked for the headers that follow our
//! head (`GetBlockHeaders` from our head hash, so that the first answer must be that block: a peer
//! that answers from another block is put aside), then for the bodies of those headers; the
//! blocks go through `Core::import` in order. An empty continuation from the best peer is the
//! caught-up proof (hash equality: the peer's chain holds our head and nothing above it). `NewBlock`
//! that extends the head is imported at once, also while a request is in flight (geth-XDC
//! `eth/handler_eth.go:205-296`); the answer to that request then skips what is already ours. A
//! peer that has not yet got our head, or not yet imported the head it announced, is "not yet", not
//! wrong: it is set aside for [`NOT_YET`] only. Receipts are not requested: the node executes every
//! block and compares the roots with the header, so a peer's receipts add nothing to verify.
//!
//! Header polls stay one at a time; body ranges of a header batch are fetched from several
//! peers at once and imported in header order. Request sizes follow measured per-peer
//! throughput and RTT. No fork handling above what `Core` supports (the parent of a
//! block must be the head).

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use alloy_primitives::{keccak256, Bytes, B256};
use tokio::{
    runtime::Handle,
    sync::{
        mpsc::{self, Receiver},
        watch, Semaphore,
    },
    task::JoinHandle,
    time::{interval, timeout, Instant},
};
use xone_consensus::verify::Body;
use xone_net::{
    eth::{
        custody_indices, is_blob_tx, BftMessage, BlockBody, Framing, GetHeaders, Message, Origin,
        Raw,
    },
    peers::{Event, Peers},
    rlpx::{DisconnectReason, PeerId},
};
use xone_primitives::Header;

use super::{
    core::{now, Core},
    from_wire,
    net::NetHandle,
    pool::PoolShared,
    short,
    snap::{Request, SnapServer},
    to_wire,
};
use crate::lifecycle::{Service, ServiceError};
use crate::observe::slow;

/// Headers asked for at a time (geth `MaxHeaderFetch` is 192).
const BATCH: u64 = 128;
/// Concurrent full-sync body ranges in flight at once.
const MAX_BODY_PEERS: usize = 4;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const BAN: Duration = Duration::from_secs(60);
/// A peer that is behind us or still importing the block it announced (geth-XDC broadcasts
/// `NewBlock` before its own import) answers an empty poll. geth-XDC never counts an empty answer at
/// the tip against a peer (`eth/sync_xdc.go:305-311`); here it only moves the next poll to another
/// peer for two block intervals.
const NOT_YET: Duration = Duration::from_secs(4);

/// Body and receipts answers read from the store at once: a 128-block batch of 20,000-tx blocks is a
/// long read, so a few run side by side and the rest wait their turn.
const SERVING: usize = 4;
/// Body and receipts requests admitted beyond the [`SERVING`] in work, waiting for a slot.
/// A request above this is dropped at once, as a full peer queue drops an answer: the peer's own
/// request times out and it asks again, perhaps of another node.
const SERVE_QUEUE: usize = 64;
/// geth `maxBodiesServe` and `maxReceiptsServe` (`eth/protocols/eth/handler.go:50,56`).
const MAX_SERVE: usize = 1024;
/// geth `softResponseLimit` (`eth/protocols/eth/handler.go:37`): the answer stops once it holds this
/// many bytes, so one request never fills the 10 MiB message limit of the transport.
const SOFT_LIMIT: usize = 2 * 1024 * 1024;

/// geth `ServiceGetBlockBodiesQuery` (`eth/protocols/eth/handlers.go:260-277`): the bodies in the order
/// asked, up to [`MAX_SERVE`] and until [`SOFT_LIMIT`] bytes are held (the block that crosses it is
/// included), and the answer stops at the first hash that `get` does not hold. A peer that holds none
/// of the range, such as an anchored node below its retention floor, answers an empty list at once: the
/// client reads "not here" and asks another peer, as it does geth. Skipping a missing block instead
/// would shift every later body against its hash.
fn bodies_answer(hashes: &[B256], mut get: impl FnMut(B256) -> Option<Body>) -> Vec<BlockBody> {
    let (mut out, mut bytes) = (vec![], 0);
    for h in hashes.iter().take(MAX_SERVE) {
        if bytes >= SOFT_LIMIT {
            break;
        }
        let Some(b) = get(*h) else {
            break;
        };
        let wire = BlockBody {
            transactions: b.transactions.iter().map(to_wire).collect(),
            uncles: b.uncles,
            withdrawals: b
                .withdrawals
                .map(|w| w.into_iter().map(xone_net::eth::Raw).collect()),
        };
        bytes += alloy_rlp::Encodable::length(&wire);
        out.push(wire);
    }
    out
}

/// geth `ServiceGetReceiptsQueryXDPOS2` (`eth/protocols/eth/handlers.go:350-373`), the same rules as
/// [`bodies_answer`] for the receipts of each block.
/// Known pooled transactions in request order. Unknown hashes are omitted (geth
/// `ServiceGetPooledTxs`, not bodies: a missing hash does not stop the rest). The answer
/// stops at [`MAX_SERVE`] hashes considered and [`SOFT_LIMIT`] response bytes; a request
/// larger than that is truncated, not rejected as a protocol error.
///
/// Each payload is wrapped with [`to_wire`] so typed transactions (EIP-2718, first byte
/// `< 0xc0`) go on the wire as RLP strings. Consensus bytes as a raw item decode as a
/// "typed transaction too short" on the peer.
fn pooled_answer(hashes: &[B256], mut get: impl FnMut(B256) -> Option<Bytes>) -> Vec<Raw> {
    let (mut out, mut bytes) = (vec![], 0);
    for h in hashes.iter().take(MAX_SERVE) {
        if bytes >= SOFT_LIMIT {
            break;
        }
        let Some(raw) = get(*h) else {
            continue;
        };
        let wire = to_wire(&raw);
        bytes = bytes.saturating_add(wire.0.len());
        if !out.is_empty() && bytes > SOFT_LIMIT {
            break;
        }
        out.push(wire);
    }
    out
}

/// geth `maxPacketSize`: a mid-block receipt list is trimmed so one packet stays under 10 MiB
/// (`eth/protocols/eth/handler.go`).
const MAX_PACKET: usize = 10 * 1024 * 1024;

/// geth `serviceGetReceiptsQuery70` (`handlers.go:309-347`). `first_index` applies only to the
/// first hash. The answer stops at a missing block, [`MAX_SERVE`] blocks, or [`SOFT_LIMIT`] at a
/// block boundary. A single block that would exceed [`MAX_PACKET`] is trimmed and
/// `last_incomplete` is set so the peer can continue from the next receipt.
fn receipts_answer(
    hashes: &[B256],
    first_index: u64,
    mut get: impl FnMut(B256) -> Option<Vec<alloy_primitives::Bytes>>,
) -> (Vec<Raw>, bool) {
    let (mut out, mut bytes) = (vec![], 0);
    for (i, h) in hashes.iter().take(MAX_SERVE).enumerate() {
        if bytes >= SOFT_LIMIT {
            break;
        }
        let Some(r) = get(*h) else {
            break;
        };
        let start = if i == 0 {
            usize::try_from(first_index).unwrap_or(usize::MAX)
        } else {
            0
        };
        let slice = if start >= r.len() {
            &[][..]
        } else {
            &r[start..]
        };
        // Leave room for the request-id / last_incomplete frame so the encoded
        // packet stays under [`codes::MAX_MESSAGE`] (10 MiB).
        let limit = MAX_PACKET.saturating_sub(bytes).saturating_sub(256);
        let Some((wire, cut)) = receipts_fit(slice, limit) else {
            // The first remaining receipt of this block does not fit: stop without appending it.
            break;
        };
        bytes = bytes.saturating_add(wire.0.len());
        out.push(wire);
        if cut {
            return (out, true);
        }
    }
    (out, false)
}

/// Encode `receipts` as one RLP list, taking a prefix that stays at or under `size_limit`.
/// `None` when the first receipt itself would exceed the limit (geth returns nothing for that
/// block and treats the response as finished).
///
/// Each receipt is converted once and the list length is summed as the prefix grows, so the work is
/// linear in the receipts taken (a block with thousands of receipts took quadratic work when the
/// whole prefix was re-encoded after every receipt).
fn receipts_fit(receipts: &[alloy_primitives::Bytes], size_limit: usize) -> Option<(Raw, bool)> {
    let mut items: Vec<Raw> = Vec::new();
    let mut payload = 0usize;
    for (i, r) in receipts.iter().enumerate() {
        let item = receipt_item(r);
        let next = payload.saturating_add(item.0.len());
        if next.saturating_add(alloy_rlp::length_of_length(next)) > size_limit {
            if i == 0 {
                return None;
            }
            return Some((Raw(alloy_rlp::encode(&items).into()), true));
        }
        payload = next;
        items.push(item);
    }
    Some((Raw(alloy_rlp::encode(&items).into()), false))
}

/// One raw RLP value per requested hash, in request order. A missing or unstored BAL is the
/// RLP empty string (`0x80`), not an empty list (EIP-8159). Unknown hashes do not stop
/// the rest of the request.
fn access_lists_answer(hashes: &[B256], mut get: impl FnMut(B256) -> Option<Bytes>) -> Vec<Raw> {
    let empty = Raw(alloy_primitives::Bytes::from_static(&[0x80]));
    let (mut out, mut bytes) = (vec![], 0);
    for h in hashes.iter().take(MAX_SERVE) {
        if bytes >= SOFT_LIMIT {
            break;
        }
        let wire = get(*h).map(Raw).unwrap_or_else(|| empty.clone());
        bytes = bytes.saturating_add(wire.0.len());
        if !out.is_empty() && bytes > SOFT_LIMIT {
            break;
        }
        out.push(wire);
    }
    out
}

/// Entries of one `NewBlockHashes` that are read. A node announces one block at a time; the rest of a
/// longer list is dropped, since each entry costs a log line and a compare (CertiK XDC-20).
const MAX_BLOCK_ANNOUNCES: usize = 256;

/// The prefix of an announcement list that is read.
fn announces_read<T>(list: &[T]) -> &[T] {
    list.get(..MAX_BLOCK_ANNOUNCES).unwrap_or(list)
}

/// geth `MaxHeaderFetch`: headers served for one `GetBlockHeaders`.
const MAX_HEADERS_SERVE: u64 = 192;

/// The `GetBlockHeaders` answer from block `start`: up to `amount` (capped at
/// [`MAX_HEADERS_SERVE`]) headers `skip + 1` apart, forward or `reverse`, stopping at the first
/// block `get` does not hold. The answer is also bounded by encoded bytes: a header that
/// would take it past [`SOFT_LIMIT`] is left for the next request, except the first one, so a
/// single oversized header still makes progress.
///
/// Consecutive headers (`skip == 0`) must also be linked by their parent hashes: if the
/// canonical chain changes under the read, the answer stops at the break rather than mixing two
/// branches.
fn headers_answer(
    start: Option<u64>,
    amount: u64,
    skip: u64,
    reverse: bool,
    mut get: impl FnMut(u64) -> Option<Header>,
) -> Vec<Header> {
    let amount = amount.min(MAX_HEADERS_SERVE);
    let step = skip.saturating_add(1);
    let (mut out, mut bytes) = (Vec::<Header>::new(), 0usize);
    let mut at = start;
    while let (Some(n), true) = (at, u64::try_from(out.len()).is_ok_and(|l| l < amount)) {
        let Some(h) = get(n) else {
            break;
        };
        if skip == 0 {
            if let Some(prev) = out.last() {
                let linked = if reverse {
                    prev.parent_hash == h.hash()
                } else {
                    h.parent_hash == prev.hash()
                };
                if !linked {
                    break;
                }
            }
        }
        let len = alloy_rlp::Encodable::length(&h);
        if !out.is_empty() && bytes.saturating_add(len) > SOFT_LIMIT {
            break;
        }
        bytes = bytes.saturating_add(len);
        out.push(h);
        at = if reverse {
            n.checked_sub(step)
        } else {
            n.checked_add(step)
        };
    }
    out
}

/// Commitments and cell proofs of one type-3 tx.
type CellProofs = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// What the RPC and the logs read of the follower.
#[derive(Default)]
pub struct Progress {
    pub start: AtomicU64,
    pub highest: AtomicU64,
    /// An empty continuation from the best peer was seen at the current head.
    pub confirmed: AtomicBool,
    /// Unix seconds of the last block a peer sent (a `NewBlock` or a non-empty bodies
    /// answer); 0 before the first.
    pub last_peer_block: AtomicU64,
}

/// how far ahead of our head a single peer's uncorroborated announcement may raise
/// [`Progress::highest`]. A larger single-peer claim is cut to this until a linked header proves it
/// or another independent peer corroborates the higher tip.
const MAX_AHEAD: u64 = 1_000_000;

/// anti-overflow / anti-`u64::MAX` cap for corroborated multi-peer claims (>100M mainnet
/// catchup from low/mid heights without letting sybil peers report `u64::MAX`).
const MAX_CORROBORATED_AHEAD: u64 = 500_000_000;

/// the source of [`Progress::highest`]. Numbers proven by headers we hold or linked
/// (`verified`) only grow; a number a peer only announced (NewBlockHashes, NewBlock, BlockRangeUpdate,
/// a vote) is tracked per peer and dropped when the peer leaves or is set aside.
/// - Any single peer's uncorroborated claim is bounded to `head + MAX_AHEAD`.
/// - When at least two connected peers independently announce tips above `head + MAX_AHEAD`, the
///   second-highest claim (bounded by `head + MAX_CORROBORATED_AHEAD`) is honoured so long catchups
///   (e.g. XDC mainnet >109M) report the true peer tip while one forged `u64::MAX` still cannot
///   raise `highestBlock` past `head + MAX_AHEAD` or past the best honest peer.
#[derive(Debug, Default)]
struct Mark {
    verified: u64,
    claims: HashMap<PeerId, u64>,
    corroborated_claims: HashMap<PeerId, u64>,
}

impl Mark {
    fn verified(&mut self, n: u64) {
        self.verified = self.verified.max(n);
    }

    fn claim(&mut self, peer: PeerId, n: u64, head: u64) {
        let single = n.min(head.saturating_add(MAX_AHEAD));
        let c = self.claims.entry(peer).or_default();
        *c = (*c).max(single);

        let corr = n.min(head.saturating_add(MAX_CORROBORATED_AHEAD));
        let rc = self.corroborated_claims.entry(peer).or_default();
        *rc = (*rc).max(corr);
    }

    fn drop_claim(&mut self, peer: &PeerId) {
        self.claims.remove(peer);
        self.corroborated_claims.remove(peer);
    }

    fn value(&self) -> u64 {
        let base = self.claims.values().copied().fold(self.verified, u64::max);
        let mut top1 = 0u64;
        let mut top2 = 0u64;
        for &v in self.corroborated_claims.values() {
            if v >= top1 {
                top2 = top1;
                top1 = v;
            } else if v > top2 {
                top2 = v;
            }
        }
        base.max(top2)
    }
}

struct Peer {
    version: u64,
    rank: u64,
    /// The head the peer last advertised: its Status head, then its announcements.
    head: B256,
    /// Measured verified throughput and RTT used to size the next request.
    cap: PeerCap,
}

/// Per-peer download capacity from verified answers only. A stalling peer
/// shrinks; advertised or unauthenticated latency is never used, and sizes stay
/// inside the protocol caps ([`MAX_HEADERS_SERVE`], [`MAX_SERVE`]).
#[derive(Clone, Copy)]
struct PeerCap {
    bps: f64,
    rtt_ms: f64,
    timeouts: u32,
}

impl Default for PeerCap {
    fn default() -> Self {
        // ~128 new headers in the 2s target window
        Self {
            bps: 32_000.0,
            rtt_ms: 200.0,
            timeouts: 0,
        }
    }
}

impl PeerCap {
    const TARGET_S: f64 = 2.0;
    const HDR_BYTES: f64 = 500.0;
    const BODY_BYTES: f64 = 8_000.0;
    const MAX_BPS: f64 = 32.0 * 1024.0 * 1024.0;

    fn record(&mut self, bytes: usize, rtt: Duration) {
        let s = rtt.as_secs_f64().max(0.001);
        let inst = (bytes as f64 / s).min(Self::MAX_BPS);
        let blended = 0.2 * inst + 0.8 * self.bps;
        // An answer inside the target window never lowers the capacity: bytes over round-trip time of a small
        // answer measures latency, not the peer, and shrank every request to one block.
        self.bps = if s > Self::TARGET_S {
            blended
        } else {
            blended.max(self.bps)
        }
        .min(Self::MAX_BPS);
        self.rtt_ms = 0.2 * rtt.as_secs_f64() * 1000.0 + 0.8 * self.rtt_ms;
        self.timeouts = 0;
    }

    fn timeout(&mut self) {
        self.timeouts = self.timeouts.saturating_add(1);
        self.bps *= 0.5;
    }

    fn stall(&self) -> f64 {
        f64::from(1u32 << self.timeouts.min(4))
    }

    /// Headers to ask, including the origin: `1..=MAX_HEADERS_SERVE`.
    fn header_amount(&self) -> u64 {
        let n = (self.bps * Self::TARGET_S / Self::HDR_BYTES / self.stall()).floor() as u64;
        n.clamp(1, MAX_HEADERS_SERVE.saturating_sub(1)) + 1
    }

    fn body_count(&self, want: usize) -> usize {
        let n = (self.bps * Self::TARGET_S / Self::BODY_BYTES / self.stall()).floor() as usize;
        n.clamp(1, MAX_SERVE).min(want)
    }
}

enum Stage {
    /// Asked from this hash: the answer must start with it.
    Headers(B256),
    /// Full-sync bodies starting at this index of [`BodyBatch`].
    Bodies(usize),
    /// Headers from our committed block, asked of a peer that does not know our head.
    Fork,
    /// The bodies of a peer's branch that leaves our chain above the committed block.
    Branch(Vec<Header>),
    /// The body of a sibling of our head, asked of the peer that voted for it.
    Sibling(Box<Header>),
}

/// A vote for a block we do not hold, at the height of our head: a sibling proposal that the network
/// may have no push of for us (geth keeps it beside the head, `keepsV2Head`). Polling from our head
/// cannot find it, so it is asked by its own hash.
fn is_sibling_vote(head_number: u64, voted_number: u64) -> bool {
    head_number != 0 && voted_number == head_number
}

/// Where the peer's `headers` (consecutive, from a block we hold) leave our chain: the index of the first one
/// that is not ours. `ours(n)` is our canonical hash at `n`. `Err` when they do not link, do not start on our
/// chain, or do not end above our head (`head`): only a longer branch replaces ours (geth `keepsV2Head`,
/// `core/blockchain.go:2419-2442`).
fn branch_start(
    headers: &[Header],
    ours: impl Fn(u64) -> Option<B256>,
    head: u64,
) -> Result<usize, &'static str> {
    let first = headers.first().ok_or("no headers")?;
    // hash each header once, not up to three times.
    let hashes: Vec<B256> = headers.iter().map(Header::hash).collect();
    if ours(first.number) != Some(hashes[0]) {
        return Err("the headers do not start on our chain");
    }
    let linked = headers
        .windows(2)
        .zip(&hashes)
        .all(|(w, h0)| w[1].parent_hash == *h0 && w[1].number == w[0].number + 1);
    if !linked {
        return Err("headers do not link");
    }
    let at = headers
        .iter()
        .zip(&hashes)
        .position(|(h, x)| ours(h.number) != Some(*x))
        .ok_or("no branch: every header is ours")?;
    if headers.last().map_or(0, |h| h.number) <= head {
        return Err("the branch does not end above our head");
    }
    Ok(at)
}

struct Inflight {
    peer: PeerId,
    id: u64,
    stage: Stage,
    deadline: Instant,
    sent: Instant,
}

/// One header batch whose bodies are being fetched from one or more peers.
/// Import only advances `next` when every earlier slot is filled, so a late
/// answer cannot reorder execution.
struct BodyBatch {
    headers: Vec<Header>,
    got: Vec<Option<BlockBody>>,
    /// The peer whose answer filled each slot.
    from: Vec<Option<PeerId>>,
    next: usize,
    /// Non-overlapping ranges currently asked of a peer: `[start, end)`.
    reserved: HashMap<PeerId, (usize, usize)>,
}

impl BodyBatch {
    fn new(headers: Vec<Header>) -> Self {
        let n = headers.len();
        Self {
            headers,
            got: vec![None; n],
            from: vec![None; n],
            next: 0,
            reserved: HashMap::new(),
        }
    }

    fn done(&self) -> bool {
        self.next >= self.headers.len()
    }

    fn reserved_at(&self, i: usize) -> bool {
        self.reserved.values().any(|&(a, b)| i >= a && i < b)
    }

    /// The next unfilled, unreserved run, up to `n` headers.
    fn take_run(&mut self, peer: PeerId, n: usize) -> Option<(usize, Vec<Header>)> {
        let n = n.max(1);
        let start = (self.next..self.headers.len())
            .find(|&i| self.got[i].is_none() && !self.reserved_at(i))?;
        let mut end = start;
        while end < self.headers.len()
            && end - start < n
            && self.got[end].is_none()
            && !self.reserved_at(end)
        {
            end += 1;
        }
        if end == start {
            return None;
        }
        self.reserved.insert(peer, (start, end));
        Some((start, self.headers[start..end].to_vec()))
    }

    fn release(&mut self, peer: &PeerId) {
        self.reserved.remove(peer);
    }

    /// The range reserved for `peer`, if any.
    fn reserved_of(&self, peer: &PeerId) -> Option<(usize, usize)> {
        self.reserved.get(peer).copied()
    }

    /// Fill `[start, end)`, the range asked of `peer`, from its answer. Bodies beyond the
    /// range are ignored, and each is checked against its header (transaction root, uncle hash)
    /// before it is taken. `Err(i)`: the body for slot `i` does not match; nothing from it on is
    /// taken. Each filled slot records `peer`.
    fn fill(
        &mut self,
        peer: PeerId,
        start: usize,
        end: usize,
        bodies: Vec<BlockBody>,
    ) -> Result<(), usize> {
        let end = end.min(self.got.len());
        for (at, b) in (start..end).zip(bodies) {
            if self.got[at].is_some() {
                continue;
            }
            if !body_matches(&self.headers[at], &b) {
                return Err(at);
            }
            self.got[at] = Some(b);
            self.from[at] = Some(peer);
        }
        Ok(())
    }
}

/// Whether a body belongs to its header: the transaction root and the uncle hash. The
/// full body rules run at import; this only attributes a wrong body to the peer that sent it.
fn body_matches(h: &Header, b: &BlockBody) -> bool {
    let txs: Vec<_> = b.transactions.iter().map(from_wire).collect();
    keccak256(alloy_rlp::encode(&b.uncles)) == h.uncle_hash
        && alloy_trie::root::ordered_trie_root_encoded(&txs) == h.tx_root
}

/// Serves the data requests of peers (headers, bodies, receipts), apart from the follower: an import that
/// the follower awaits (seconds, for a block of 20,000 transactions) never delays an answer, and an
/// answer never delays an import.
struct Server {
    core: Arc<Core>,
    peers: Peers,
    pool: Arc<PoolShared>,
    /// Body, receipts and pooled-transaction answers in work at once ([`SERVING`]).
    serving: Arc<Semaphore>,
    /// Admitted body, receipts and pooled-transaction jobs, in work or waiting for `serving`.
    jobs: ServeJobs,
    /// `--p2p.maxupload`: bodies and receipts count against it.
    budget: Option<Arc<super::upload_budget::UploadBudget>>,
}

/// The bounded set of body and receipts jobs: at most [`SERVING`] + [`SERVE_QUEUE`] exist at once,
/// in work or waiting. The tasks belong to a `JoinSet`, so dropping the server (the end of the
/// event stream at shutdown) aborts every queued job instead of leaving it behind.
struct ServeJobs {
    admitted: Arc<Semaphore>,
    tasks: tokio::task::JoinSet<()>,
}

impl ServeJobs {
    fn new(capacity: usize) -> Self {
        Self {
            admitted: Arc::new(Semaphore::new(capacity)),
            tasks: tokio::task::JoinSet::new(),
        }
    }

    /// Runs `job` holding one admission ticket; `false` (nothing spawned) when all are taken.
    fn try_spawn<F>(&mut self, job: impl FnOnce() -> F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        while self.tasks.try_join_next().is_some() {}
        let Ok(ticket) = self.admitted.clone().try_acquire_owned() else {
            return false;
        };
        let fut = job();
        self.tasks.spawn(async move {
            fut.await;
            drop(ticket);
        });
        true
    }
}

impl Server {
    /// Answers a header, body or receipts request of a peer. Headers come from the history at once.
    /// Bodies and receipts of old blocks are read from the segment files, which for 20,000-tx blocks is
    /// long: that read runs on a blocking thread of its own, and nothing of the follower is awaited, so
    /// a request waits neither for an import in progress nor for the import lock ([`Core::records`],
    /// the old-body serving fix).
    fn serve(&mut self, peer: &PeerId, msg: &Message) {
        let reply = match msg {
            Message::GetBlockHeaders { id, query } => {
                let h = self.core.hist.read();
                // A hash origin answers that exact header: a hash this node does not hold
                // on its canonical chain (a side branch, or an index entry left by a reorg) gets
                // an empty answer instead of the canonical block at the same height.
                let start = match query.origin {
                    Origin::Number(n) => Some(n),
                    Origin::Hash(x) => h.header_by_hash(x).map(|hd| hd.number),
                };
                let out = headers_answer(start, query.amount, query.skip, query.reverse, |n| {
                    h.header_at(n).map(|s| s.into_owned())
                });
                Message::BlockHeaders {
                    id: *id,
                    headers: out,
                }
            }
            Message::GetBlockBodies { id, .. } | Message::GetReceipts { id, .. }
                if !super::upload_budget::allows(self.budget.as_deref()) =>
            {
                // the budget is spent; the empty answer sends the peer elsewhere
                if matches!(msg, Message::GetReceipts { .. }) {
                    Message::Receipts {
                        id: *id,
                        last_incomplete: false,
                        per_block: Vec::new(),
                    }
                } else {
                    Message::BlockBodies {
                        id: *id,
                        bodies: Vec::new(),
                    }
                }
            }
            Message::GetBlockBodies { id, hashes } => {
                let (id, hashes, budget) = (*id, hashes.clone(), self.budget.clone());
                return self.serve_blocking(*peer, move |core| {
                    let bodies = bodies_answer(&hashes, |h| core.body(core.number_of(h)?, h));
                    super::upload_budget::charge(
                        budget.as_deref(),
                        alloy_rlp::Encodable::length(&bodies),
                    );
                    Message::BlockBodies { id, bodies }
                });
            }
            Message::GetReceipts {
                id,
                first_index,
                hashes,
            } => {
                let (id, first_index, hashes) = (*id, *first_index, hashes.clone());
                let budget = self.budget.clone();
                return self.serve_blocking(*peer, move |core| {
                    let (per_block, last_incomplete) = receipts_answer(&hashes, first_index, |h| {
                        core.receipts(core.number_of(h)?, h)
                    });
                    super::upload_budget::charge(
                        budget.as_deref(),
                        alloy_rlp::Encodable::length(&per_block),
                    );
                    Message::Receipts {
                        id,
                        last_incomplete,
                        per_block,
                    }
                });
            }
            Message::GetPooledTransactions { id, hashes } => {
                let (id, hashes, pool) = (*id, hashes.clone(), self.pool.clone());
                return self.serve_blocking(*peer, move |_| Message::PooledTransactions {
                    id,
                    txs: pooled_answer(&hashes, |h| pool.raw_served(&h)),
                });
            }
            Message::GetBlockAccessLists { id, hashes } => {
                let (id, hashes) = (*id, hashes.clone());
                return self.serve_blocking(*peer, move |core| Message::BlockAccessLists {
                    id,
                    lists: access_lists_answer(&hashes, |h| {
                        // Stored lists are not yet persisted on the serving path; an empty
                        // string is a valid answer when the BAL is unavailable (EIP-8159).
                        let _ = (core, h);
                        None
                    }),
                });
            }
            _ => return,
        };
        // a full queue of the peer drops the answer; it asks again
        let _ = self.peers.send(peer, reply);
    }

    /// Builds the answer on a blocking thread, at most [`SERVING`] at a time, and sends it.
    /// Admission is bounded ([`ServeJobs`]): a flood drops the excess instead of piling up waiters.
    fn serve_blocking(
        &mut self,
        peer: PeerId,
        make: impl FnOnce(&Core) -> Message + Send + 'static,
    ) {
        let (core, peers, gate) = (self.core.clone(), self.peers.clone(), self.serving.clone());
        let admitted = self.jobs.try_spawn(|| async move {
            let Ok(_slot) = gate.acquire_owned().await else {
                return;
            };
            if let Ok(reply) = tokio::task::spawn_blocking(move || make(&core)).await {
                // a full queue of the peer drops the answer; it asks again
                let _ = peers.send(&peer, reply);
            }
        });
        if !admitted {
            tracing::debug!(target: "chain", "serving queue full: request of {} dropped", short(&peer));
        }
    }
}

/// Hashes one peer may have announced and not yet delivered (geth `maxTxAnnounces`).
const MAX_ANNOUNCED_PER_PEER: usize = 4096;
/// Hashes asked for in one `GetPooledTransactions` (geth `maxTxRetrievals`).
const MAX_ANNOUNCE_REQUEST: usize = 256;
/// An announced hash not delivered in this time is forgotten (geth `txFetchTimeout`: 5 s; this is
/// generous, so a slow peer is not dropped for an answer that is merely late).
const ANNOUNCE_TIMEOUT: Duration = Duration::from_secs(60);

/// eth/68+ announcement state: the metadata (type, size) of each hash a peer announced and
/// we asked for, used to drop a peer whose `PooledTransactions` reply does not match, and the
/// announcement order, used when the delivered hash lookup misses. Bounded: at most
/// [`MAX_ANNOUNCED_PER_PEER`] entries per peer, oldest out first; an entry leaves on delivery,
/// after [`ANNOUNCE_TIMEOUT`] and when the peer goes.
#[derive(Debug, Default)]
struct Announced {
    meta: HashMap<PeerId, HashMap<B256, (u8, u64)>>,
    order: HashMap<PeerId, Vec<(B256, Instant)>>,
}

impl Announced {
    fn meta_of(&self, peer: &PeerId) -> Option<&HashMap<B256, (u8, u64)>> {
        self.meta.get(peer)
    }

    /// The hash announced `index`-th among the outstanding ones of `peer`.
    fn nth(&self, peer: &PeerId, index: usize) -> Option<&B256> {
        self.order.get(peer)?.get(index).map(|(h, _)| h)
    }

    /// Record an announcement and return `(to request, forgotten)`. A hash `held` (in the pool)
    /// or already outstanding from this peer is skipped; at most [`MAX_ANNOUNCE_REQUEST`] are
    /// taken. Timed-out entries, and then the oldest ones beyond [`MAX_ANNOUNCED_PER_PEER`], are
    /// forgotten.
    fn record(
        &mut self,
        peer: PeerId,
        ann: &xone_net::eth::NewPooledHashes,
        now: Instant,
        held: impl Fn(&B256) -> bool,
    ) -> (Vec<(B256, u8)>, Vec<B256>) {
        let mut gone = self.expire(&peer, now);
        let meta = self.meta.entry(peer).or_default();
        let order = self.order.entry(peer).or_default();
        let mut take = Vec::new();
        for (i, h) in ann.hashes.iter().enumerate() {
            if take.len() >= MAX_ANNOUNCE_REQUEST {
                break;
            }
            if meta.contains_key(h) || held(h) {
                continue;
            }
            let typ = ann.types.get(i).copied().unwrap_or(0);
            let size = ann.sizes.get(i).copied().unwrap_or(0);
            meta.insert(*h, (typ, size));
            order.push((*h, now));
            take.push((*h, typ));
        }
        let over = order.len().saturating_sub(MAX_ANNOUNCED_PER_PEER);
        for (h, _) in order.drain(..over) {
            meta.remove(&h);
            gone.push(h);
        }
        (take, gone)
    }

    /// Forget the entries of `peer` older than [`ANNOUNCE_TIMEOUT`]; returns their hashes.
    fn expire(&mut self, peer: &PeerId, now: Instant) -> Vec<B256> {
        let (Some(meta), Some(order)) = (self.meta.get_mut(peer), self.order.get_mut(peer)) else {
            return Vec::new();
        };
        let old = order
            .iter()
            .take_while(|(_, at)| now.saturating_duration_since(*at) >= ANNOUNCE_TIMEOUT)
            .count();
        order
            .drain(..old)
            .map(|(h, _)| {
                meta.remove(&h);
                h
            })
            .collect()
    }

    /// Forget the delivered `hashes` of `peer`.
    fn delivered(&mut self, peer: &PeerId, hashes: &HashSet<B256>) {
        if let Some(m) = self.meta.get_mut(peer) {
            m.retain(|h, _| !hashes.contains(h));
        }
        if let Some(o) = self.order.get_mut(peer) {
            o.retain(|(h, _)| !hashes.contains(h));
        }
    }

    /// Forget everything of `peer`; returns the hashes it had outstanding.
    fn forget(&mut self, peer: &PeerId) -> Vec<B256> {
        self.meta.remove(peer);
        self.order
            .remove(peer)
            .map(|o| o.into_iter().map(|(h, _)| h).collect())
            .unwrap_or_default()
    }

    #[cfg(test)]
    fn len(&self, peer: &PeerId) -> usize {
        self.meta.get(peer).map_or(0, HashMap::len)
    }
}

/// Unanswered pool requests kept per peer; the oldest is forgotten beyond it.
const MAX_TX_REQUESTS_PER_PEER: usize = 32;
/// A pool request not answered in this time is closed; a later reply is unsolicited.
const TX_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Blob sidecars kept for `Cells` verification, oldest out first. Each entry holds at most
/// one transaction's commitments and cell proofs.
const MAX_BLOB_SIDECARS: usize = 1024;
/// `Cells` replies waiting for their sidecar, and how long one waits.
const MAX_PENDING_CELL_REPLIES: usize = 256;
const PENDING_CELLS_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxAsk {
    Pooled,
    Cells,
}

/// Open `GetPooledTransactions` / `GetCells` requests per peer. A `PooledTransactions` or
/// `Cells` message that answers none is unsolicited and dropped. A bare (eth/100) request has no
/// id; its reply closes the oldest bare request of that kind.
#[derive(Debug, Default)]
struct TxRequests {
    open: HashMap<PeerId, VecDeque<(TxAsk, Option<u64>, Instant)>>,
}

impl TxRequests {
    fn sent(&mut self, peer: PeerId, ask: TxAsk, id: Option<u64>, now: Instant) {
        let q = self.open.entry(peer).or_default();
        q.push_back((ask, id, now));
        while q.len() > MAX_TX_REQUESTS_PER_PEER {
            q.pop_front();
        }
    }

    /// Whether a reply of `ask` with `id` answers an open request of `peer`; that request closes.
    fn answer(&mut self, peer: &PeerId, ask: TxAsk, id: Option<u64>, now: Instant) -> bool {
        let Some(q) = self.open.get_mut(peer) else {
            return false;
        };
        q.retain(|(_, _, at)| now.saturating_duration_since(*at) < TX_REQUEST_TIMEOUT);
        let at = q.iter().position(|(a, i, _)| *a == ask && *i == id);
        at.and_then(|p| q.remove(p)).is_some()
    }

    fn forget(&mut self, peer: &PeerId) {
        self.open.remove(peer);
    }
}

/// [`CellProofs`] by transaction hash, at most [`MAX_BLOB_SIDECARS`], oldest out first.
#[derive(Debug, Default)]
struct BlobSidecars {
    map: HashMap<B256, CellProofs>,
    order: VecDeque<B256>,
}

impl BlobSidecars {
    fn insert(&mut self, h: B256, v: CellProofs) {
        if self.map.insert(h, v).is_none() {
            self.order.push_back(h);
        }
        while self.order.len() > MAX_BLOB_SIDECARS {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
    }

    fn get(&self, h: &B256) -> Option<&CellProofs> {
        self.map.get(h)
    }

    fn contains_key(&self, h: &B256) -> bool {
        self.map.contains_key(h)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

/// One `Cells` entry that arrived before its sidecar.
#[derive(Debug)]
struct PendingCell {
    peer: PeerId,
    hash: B256,
    cells: Vec<Bytes>,
    mask: [u8; 16],
    at: Instant,
}

/// [`PendingCell`]s, at most [`MAX_PENDING_CELL_REPLIES`] (oldest out first), each for at most
/// [`PENDING_CELLS_TIMEOUT`], and none of a peer that went.
#[derive(Debug, Default)]
struct PendingCellReplies {
    q: VecDeque<PendingCell>,
}

impl PendingCellReplies {
    fn push(&mut self, c: PendingCell) {
        self.q.push_back(c);
        while self.q.len() > MAX_PENDING_CELL_REPLIES {
            self.q.pop_front();
        }
    }

    /// Every entry not timed out, oldest first; the queue is left empty.
    fn take(&mut self, now: Instant) -> Vec<PendingCell> {
        self.q
            .drain(..)
            .filter(|c| now.saturating_duration_since(c.at) < PENDING_CELLS_TIMEOUT)
            .collect()
    }

    fn forget(&mut self, peer: &PeerId) {
        self.q.retain(|c| c.peer != *peer);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.q.len()
    }
}

struct Follower {
    core: Arc<Core>,
    peers: Peers,
    pool: Arc<PoolShared>,
    progress: Arc<Progress>,
    known: HashMap<PeerId, Peer>,
    banned: HashMap<PeerId, Instant>,
    /// Monotonic zero of the receive log lines.
    started: Instant,
    /// transactions each peer sent that were refused for a state-independent reason.
    bad_txs: HashMap<PeerId, u32>,
    next_id: u64,
    /// Announced type-3 hashes waiting for a `GetCells` fetch.
    pending_cells: HashSet<B256>,
    /// EIP-8070 availability check: a partial `GetCells` needs two full-availability announcers.
    avail: super::custody::Availability<PeerId>,
    /// eth/68+ announcements per peer, bounded.
    ann: Announced,
    /// Commitments and cell proofs of type-3 txs, used to verify `Cells` replies, bounded.
    blob_sidecars: BlobSidecars,
    /// Cells delivered before the matching sidecar was stored, bounded.
    pending_cell_replies: PendingCellReplies,
    /// Open `GetPooledTransactions` and `GetCells` requests: a reply must answer one.
    tx_reqs: TxRequests,
    inflights: HashMap<PeerId, Inflight>,
    /// Full-sync bodies of the current header batch, filled by concurrent peers.
    batch: Option<BodyBatch>,
    /// Requests of snap/1 and xpre/1, to the [`SnapServer`] task.
    snap: mpsc::Sender<Request>,
    /// Votes, timeouts and SyncInfos for the producer's BFT machine (`--mine` only).
    bft: Option<Bft>,
    /// Closed by the disk guard: no block is imported while it is closed (ADR-007 section 7).
    gate: crate::diskguard::ImportGate,
    /// `--synctarget`: nothing above this block is imported; once it is held, no more headers are asked.
    stop_at: Option<B256>,
    /// `--halt.block` / `--halt.time`.
    halt: Arc<crate::syncstop::Halt>,
    /// remote `Transactions` are taken only once the initial sync is done (the first empty
    /// continuation from the best peer at our head), as geth `acceptTxs`; it never closes again.
    /// Before, they are dropped unread: a far-behind head would judge them on stale state and
    /// their validation would compete with the import.
    txs: TxIntake,
    /// whose ordinary transactions are taken (`--txpool.ingress`).
    ingress: crate::config::TxIngress,
    /// Votes for a block this node does not hold.
    wants: BlockWants,
    /// verified and claimed block numbers behind [`Progress::highest`].
    mark: Mark,
    /// BFT messages dropped because the producer's channel was full.
    bft_dropped: u64,
    /// Sibling wants of votes that came while their peer had a request open, asked by `kick`.
    deferred: Vec<Want>,
}

/// The bound of [`Follower::deferred`].
const DEFERRED_WANTS: usize = 16;

/// the transactions of a peer's `Transactions` message that `ingress` takes. A limited
/// ingress keeps only the sign transactions (to 0x89 or 0x90) of an untrusted peer, read from the
/// RLP before any sender recovery, so the validators' liveness never depends on the policy.
fn ingress_filter(ingress: crate::config::TxIngress, trusted: bool, raws: Vec<Raw>) -> Vec<Raw> {
    if ingress.takes(trusted) {
        return raws;
    }
    raws.into_iter()
        .filter(|r| xone_builder::txpool::special::raw_is_special(&from_wire(r)))
        .collect()
}

/// whether remote transactions are taken, see [`Follower::txs`].
#[derive(Debug, Default)]
struct TxIntake {
    open: bool,
    /// Transaction messages dropped while the initial sync ran.
    dropped: u64,
}

impl TxIntake {
    /// A `Transactions` message arrived: `true` when it is to be handled.
    fn admit(&mut self) -> bool {
        if !self.open {
            self.dropped += 1;
        }
        self.open
    }
    /// The initial sync is done; `true` the first time.
    fn open(&mut self) -> bool {
        !std::mem::replace(&mut self.open, true)
    }
}

/// the bound of [`BlockWants`] between two follower drains.
const MAX_BLOCK_WANTS: usize = 256;

/// A vote named a block this node does not hold. The producer queues the sending peer
/// and hash so the follower can request that block from that peer.
#[derive(Clone, Default)]
pub struct BlockWants {
    inner: Arc<Mutex<Vec<Want>>>,
}

/// One queued fetch: the peer that sent the vote, and the block it voted for.
#[derive(Clone, Copy, Debug)]
pub struct Want {
    pub peer: PeerId,
    pub hash: B256,
    pub number: u64,
}

impl BlockWants {
    /// Records a fetch when `have` is `None` (the hash is not in local history).
    pub fn want_if_missing(
        &self,
        have: Option<u64>,
        peer: PeerId,
        hash: B256,
        number: u64,
    ) -> bool {
        if have.is_some() {
            return false;
        }
        self.push(peer, hash, number);
        true
    }

    /// a `(peer, hash)` already queued is not queued again, and a full queue drops the want
    /// (the next vote or SyncInfo for that block asks again).
    pub fn push(&self, peer: PeerId, hash: B256, number: u64) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() < MAX_BLOCK_WANTS && !g.iter().any(|w| w.peer == peer && w.hash == hash) {
            g.push(Want { peer, hash, number });
        }
    }

    pub fn take(&self) -> Vec<Want> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *g)
    }
}

/// Where the follower hands the BFT messages of its peers: the producer verifies them, then relays them.
/// Bounded: a producer stalled in a seal wait or a retrying signer no longer lets it grow.
pub type Bft = std::sync::mpsc::SyncSender<(PeerId, BftMessage)>;

/// the bound of the [`Bft`] channel. 4096 messages is about 16 rounds of votes and timeouts of
/// 108 masternodes and 100 peers' SyncInfos; per peer the net layer already keeps at most 256.
pub const BFT_QUEUE: usize = 4096;

/// hand one BFT message to the producer. A full channel drops the new message, as xOneGo's
/// per-peer BFT queues do (`eth/xdpos2_bft.go` `enqueueMessage`: "queue full ..., dropped"); the
/// sender relays it again or a SyncInfo carries its certificate. Returns false when it was dropped.
fn forward_bft(tx: &Bft, peer: PeerId, m: BftMessage, dropped: &mut u64) -> bool {
    match tx.try_send((peer, m)) {
        Ok(()) => true,
        Err(std::sync::mpsc::TrySendError::Full(_)) => {
            *dropped += 1;
            if dropped.is_power_of_two() {
                eprintln!(
                    "chain: BFT queue to the producer is full ({BFT_QUEUE}); {dropped} message(s) dropped so far"
                );
            }
            false
        }
        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => false,
    }
}

/// One block's receipts as eth/69+ carries them: each item is the network list
/// `[txType, status or post-state, cumulativeGasUsed, logs]` (no bloom). A typed
/// consensus receipt is therefore not wrapped as an RLP string. Hive GetLargeReceipts
/// (and geth-XDC on the XDC wire) hash this form, not [`Receipt::encode_consensus`].
#[cfg(test)]
pub(crate) fn receipts_wire(receipts: &[alloy_primitives::Bytes]) -> Raw {
    let items: Vec<Raw> = receipts.iter().map(receipt_item).collect();
    Raw(alloy_rlp::encode(&items).into())
}

/// One receipt as its network item.
fn receipt_item(r: &alloy_primitives::Bytes) -> Raw {
    Raw(xone_consensus::verify::Receipt::decode(r)
        .map(|rec| rec.encode_network().into())
        .unwrap_or_else(|_| to_wire(r).0))
}

pub(crate) fn to_body(b: BlockBody) -> (Body, usize) {
    let n = b.transactions.len();
    (
        Body {
            transactions: b.transactions.iter().map(from_wire).collect(),
            uncles: b.uncles,
            withdrawals: b.withdrawals.map(|w| w.into_iter().map(|r| r.0).collect()),
        },
        n,
    )
}

/// permanently invalid transactions (bad signature, undecodable, under intrinsic gas, ...)
/// a peer may send before it is set aside for [`BAN`]. A refusal that depends on the state
/// (balance, nonce, price, a full pool) is never counted.
const BAD_TXS_LIMIT: u32 = 32;

impl Follower {
    fn charge_bad_txs(&mut self, p: PeerId, bad: usize) {
        if bad == 0 {
            return;
        }
        if self.bad_txs.len() > 4096 {
            self.bad_txs.clear();
        }
        let n = self.bad_txs.entry(p).or_default();
        *n = n.saturating_add(u32::try_from(bad).unwrap_or(u32::MAX));
        if *n >= BAD_TXS_LIMIT {
            self.bad_txs.remove(&p);
            self.set_aside(p, "sent invalid transactions", BAN);
        }
    }

    /// a number proven by a header we hold or a linked batch.
    fn mark_verified(&mut self, n: u64) {
        self.mark.verified(n);
        self.publish_mark();
    }

    /// a number a peer only announced.
    fn mark_claim(&mut self, peer: PeerId, n: u64) {
        let head = self.core.head().0;
        self.mark.claim(peer, n, head);
        self.publish_mark();
    }

    fn drop_claim(&mut self, peer: &PeerId) {
        self.mark.drop_claim(peer);
        self.publish_mark();
    }

    fn publish_mark(&self) {
        self.progress
            .highest
            .store(self.mark.value(), Ordering::Relaxed);
    }

    /// An import error is the peer's fault unless the block is only early: a timestamp ahead of our clock
    /// passes later, and geth queues such a block instead of punishing its sender.
    fn blame(&mut self, p: PeerId, why: &str, early: bool) {
        if early {
            eprintln!(
                "chain: block from {} is ahead of our clock, dropped: {why}",
                short(&p)
            );
        } else {
            self.ban(p, why);
        }
    }

    fn ban(&mut self, p: PeerId, why: &str) {
        self.set_aside(p, why, BAN);
    }

    fn set_aside(&mut self, p: PeerId, why: &str, d: Duration) {
        eprintln!(
            "chain: setting peer {} aside for {} s: {why}",
            short(&p),
            d.as_secs()
        );
        self.banned.insert(p, Instant::now() + d);
        self.drop_claim(&p);
        if self.inflights.remove(&p).is_some() {
            if let Some(b) = self.batch.as_mut() {
                b.release(&p);
            }
        }
    }

    /// Immediate subprotocol disconnect (Hive blob-violation tests wait only 100 ms).
    fn drop_protocol(&mut self, p: PeerId, why: &str) {
        eprintln!("chain: disconnecting peer {}: {why}", short(&p));
        self.forget_announced(&p);
        self.known.remove(&p);
        self.drop_claim(&p);
        // hashes announced only by this peer are left; GetCells is retried from others
        if self.inflights.remove(&p).is_some() {
            if let Some(b) = self.batch.as_mut() {
                b.release(&p);
            }
        }
        if !self
            .peers
            .disconnect(&p, DisconnectReason::SubprotocolError)
        {
            eprintln!(
                "chain: disconnect of {} was not queued (peer already gone)",
                short(&p)
            );
        }
    }

    /// Drop the announcements of a peer that went, and the cell fetches only they waited for.
    fn forget_announced(&mut self, peer: &PeerId) {
        for h in self.ann.forget(peer) {
            self.pending_cells.remove(&h);
        }
        self.avail.forget_peer(peer);
        self.tx_reqs.forget(peer);
        self.pending_cell_replies.forget(peer);
    }

    fn on_announce(&mut self, peer: PeerId, ann: &xone_net::eth::NewPooledHashes) {
        if ann.hashes.is_empty() {
            return;
        }
        self.pool.gossip_known(&peer, &ann.hashes);
        self.note_availability(peer, ann);
        let pool = self.pool.clone();
        let (take, gone) = self
            .ann
            .record(peer, ann, Instant::now(), |h| pool.raw(h).is_some());
        for h in gone {
            self.pending_cells.remove(&h);
        }
        if take.is_empty() {
            return;
        }
        for (h, typ) in &take {
            if *typ == 0x03 {
                self.pending_cells.insert(*h);
            }
        }
        let (_, id) = self.rid(&peer);
        self.tx_reqs.sent(peer, TxAsk::Pooled, id, Instant::now());
        let _ = self.peers.send(
            &peer,
            Message::GetPooledTransactions {
                id,
                hashes: take.into_iter().map(|(h, _)| h).collect(),
            },
        );
        // GetCells is sent after the envelope is received (on_txs) so the
        // sidecar is already stored for cell verification.
    }

    /// eth/72: count `peer` as a full-availability announcer of the type-3 hashes it announced
    /// with every column, and ask the cells of delivered transactions that were waiting for it.
    fn note_availability(&mut self, peer: PeerId, ann: &xone_net::eth::NewPooledHashes) {
        let Some(mask) = ann.mask else { return };
        if self.known.get(&peer).map_or(0, |p| p.version) < 72 {
            return;
        }
        let blob: Vec<B256> = ann
            .hashes
            .iter()
            .enumerate()
            .filter(|(i, _)| ann.types.get(*i) == Some(&0x03))
            .map(|(_, h)| *h)
            .collect();
        if blob.is_empty() {
            return;
        }
        let ready = self
            .avail
            .announced(peer, &blob, &mask, Instant::now().into_std());
        self.send_cell_fetches(ready);
    }

    /// Send `GetCells` for each `(peer, mask)` group.
    fn send_cell_fetches(&mut self, fetches: Vec<super::custody::Delta<PeerId>>) {
        for d in fetches {
            if self.known.get(&d.peer).map_or(0, |p| p.version) < 72 {
                continue;
            }
            let (_, id) = self.rid(&d.peer);
            self.tx_reqs.sent(d.peer, TxAsk::Cells, id, Instant::now());
            let _ = self.peers.send(
                &d.peer,
                Message::GetCells {
                    id,
                    hashes: d.hashes,
                    mask: d.mask,
                },
            );
        }
    }

    fn announced_mismatch(announced: Option<&(u8, u64)>, typ: u8, sizes: &[u64]) -> bool {
        let Some(&(want_typ, want_size)) = announced else {
            return false;
        };
        if typ != want_typ {
            return true;
        }
        // geth allows 8 bytes of RLP vs consensus size wiggle. Drop only when
        // none of the size candidates (wire, consensus, geth Size()) is inside.
        sizes.iter().all(|n| n.abs_diff(want_size) > 8)
    }

    /// geth `Transaction.Size()` for a typed delivery: type byte + canonical
    /// payload, plus `rlp.ListSize` of the sidecar tail when one is present.
    fn geth_tx_size(cons: &[u8]) -> u64 {
        let Some((&ty, rest)) = cons.split_first() else {
            return 0;
        };
        if ty >= 0xc0 {
            return cons.len() as u64;
        }
        if !xone_executor::tx::is_blob_type(ty) {
            return cons.len() as u64;
        }
        let mut buf = rest;
        let Ok(outer) = alloy_rlp::Header::decode(&mut buf) else {
            return cons.len() as u64;
        };
        if !outer.list {
            return cons.len() as u64;
        }
        let mut peek = buf;
        let Ok(first) = alloy_rlp::Header::decode(&mut peek) else {
            return cons.len() as u64;
        };
        if !first.list {
            return cons.len() as u64;
        }
        let first_len = (buf.len() - peek.len()) + first.payload_length;
        let Some(tail) = buf.get(first_len..) else {
            return cons.len() as u64;
        };
        let mut hdr = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: tail.len(),
        }
        .encode(&mut hdr);
        // 1 (type) + canonical payload item + ListSize(sidecar)
        (1 + first_len + hdr.len() + tail.len()) as u64
    }

    fn tx_hash_candidates(cons: &[u8], wire: &[u8]) -> Vec<B256> {
        let mut out = Vec::with_capacity(3);
        if let Ok(c) = xone_executor::tx::consensus_encoding(cons) {
            out.push(keccak256(&c));
        }
        out.push(keccak256(cons));
        if wire != cons {
            out.push(keccak256(wire));
        }
        out
    }

    fn announced_meta(
        &self,
        peer: PeerId,
        cons: &[u8],
        wire: &[u8],
        index: usize,
    ) -> Option<(u8, u64)> {
        let slot = self.ann.meta_of(&peer)?;
        for h in Self::tx_hash_candidates(cons, wire) {
            if let Some(m) = slot.get(&h) {
                return Some(*m);
            }
        }
        slot.get(self.ann.nth(&peer, index)?).copied()
    }

    fn remember_blob_sidecar(&mut self, cons: &[u8], wire: &[u8]) {
        xone_evm::kzg::warmup();
        let Some((_, commitments, proofs)) = xone_executor::tx::blob_sidecar(cons) else {
            return;
        };
        if commitments.is_empty() || proofs.is_empty() {
            return;
        }
        for h in Self::tx_hash_candidates(cons, wire) {
            self.blob_sidecars
                .insert(h, (commitments.clone(), proofs.clone()));
        }
    }

    fn on_pooled(&mut self, peer: PeerId, raws: &[Raw]) {
        // Check announcement metadata for the whole batch before any KZG work
        // so a size/type violation disconnects before Hive's ~2s read deadline.
        for (i, r) in raws.iter().enumerate() {
            let cons = from_wire(r);
            let typ = match cons.first() {
                Some(&b) if b < 0xc0 => b,
                _ => 0,
            };
            let meta = self.announced_meta(peer, &cons, &r.0, i);
            // Compare only geth Size() with an 8-byte wiggle. Wire and consensus
            // lengths can sit within 8 bytes of a Size()+10 announcement and
            // would hide the violation.
            if Self::announced_mismatch(meta.as_ref(), typ, &[Self::geth_tx_size(&cons)]) {
                self.drop_protocol(peer, "announced transaction type or size mismatch");
                return;
            }
        }
        let version = self.known.get(&peer).map(|p| p.version).unwrap_or(0);
        for r in raws {
            let cons = from_wire(r);
            if cons
                .first()
                .copied()
                .is_some_and(xone_executor::tx::is_blob_type)
            {
                if let Err(e) = xone_executor::tx::check_blob_delivery(&cons, version) {
                    self.drop_protocol(peer, &format!("blob delivery: {e}"));
                    return;
                }
                self.remember_blob_sidecar(&cons, &r.0);
            }
        }
        // delivered: no longer outstanding
        let done: HashSet<B256> = raws
            .iter()
            .flat_map(|r| Self::tx_hash_candidates(&from_wire(r), &r.0))
            .collect();
        self.ann.delivered(&peer, &done);
        self.flush_pending_cells();
        self.on_txs(peer, raws);
    }

    fn on_cells(&mut self, peer: PeerId, hashes: &[B256], cells: &Raw, mask: [u8; 16]) {
        // `cells` is one RLP item: a list of per-tx cell lists.
        let decoded: Result<Vec<Vec<Bytes>>, _> = alloy_rlp::Decodable::decode(&mut &cells.0[..]);
        let Ok(per_tx) = decoded else {
            self.drop_protocol(peer, "blob delivery: malformed cells");
            return;
        };
        if per_tx.len() != hashes.len() {
            self.drop_protocol(peer, "blob delivery: cells reply length mismatch");
            return;
        }
        for (hash, delivered) in hashes.iter().zip(per_tx.iter()) {
            if self.blob_sidecars.contains_key(hash) {
                if !self.verify_cell_delivery(peer, hash, delivered, mask) {
                    return;
                }
            } else {
                self.pending_cell_replies.push(PendingCell {
                    peer,
                    hash: *hash,
                    cells: delivered.clone(),
                    mask,
                    at: Instant::now(),
                });
            }
        }
    }

    fn verify_cell_delivery(
        &mut self,
        peer: PeerId,
        hash: &B256,
        delivered: &[Bytes],
        mask: [u8; 16],
    ) -> bool {
        let indices = custody_indices(&mask);
        let Some((commitments, proofs)) = self.blob_sidecars.get(hash) else {
            return true;
        };
        if indices.is_empty() && !delivered.is_empty() {
            self.drop_protocol(
                peer,
                "blob delivery: cells delivered with empty custody mask",
            );
            return false;
        }
        let cells: Vec<Vec<u8>> = delivered.iter().map(|c| c.to_vec()).collect();
        // mainnet eth/72 peers answer multi-blob requests in index-major order
        let blobs = commitments.len();
        match xone_evm::kzg::verify_cells_any_order(&cells, commitments, proofs, &indices) {
            Ok(order) => {
                let index_major = order == xone_evm::kzg::CellOrder::IndexMajor;
                if index_major {
                    tracing::debug!(target: "xone_net::peer", "peer {peer}: cells of {hash} in index-major order");
                }
                // the verified cells are held per column
                super::custody::held().record(*hash, peer, &mask, blobs, delivered, index_major);
                true
            }
            Err(e) => {
                self.drop_protocol(peer, &format!("blob delivery: invalid cells: {e}"));
                false
            }
        }
    }

    fn flush_pending_cells(&mut self) {
        let pending = self.pending_cell_replies.take(Instant::now());
        for c in pending {
            if self.blob_sidecars.contains_key(&c.hash) {
                if !self.verify_cell_delivery(c.peer, &c.hash, &c.cells, c.mask) {
                    return;
                }
            } else {
                self.pending_cell_replies.push(c);
            }
        }
    }

    /// a grown custody set fetches the new columns of the held transactions (the delta)
    /// from a peer that served them; columns a contraction dropped are pruned two slots later.
    fn custody_tick(&mut self, now: Instant) {
        let deltas = {
            let mut h = super::custody::held();
            let t = now.into_std();
            let d = h.on_custody(super::custody::current(), t);
            h.prune(t);
            d
        };
        for d in deltas {
            let v = self.known.get(&d.peer).map(|p| p.version).unwrap_or(0);
            if v < 72 {
                continue;
            }
            let (_, id) = self.rid(&d.peer);
            self.tx_reqs.sent(d.peer, TxAsk::Cells, id, now);
            let _ = self.peers.send(
                &d.peer,
                Message::GetCells {
                    id,
                    hashes: d.hashes,
                    mask: d.mask,
                },
            );
        }
    }

    fn on_txs(&mut self, peer: PeerId, raws: &[Raw]) {
        if raws.is_empty() {
            return;
        }
        let version = self.known.get(&peer).map(|p| p.version).unwrap_or(0);
        for r in raws {
            let cons = from_wire(r);
            if cons
                .first()
                .copied()
                .is_some_and(xone_executor::tx::is_blob_type)
            {
                if let Err(e) = xone_executor::tx::check_blob_delivery(&cons, version) {
                    self.drop_protocol(peer, &format!("blob delivery: {e}"));
                    return;
                }
            }
        }
        // Fetch cells even before the intake gate opens: Hive testers announce
        // blob txs and wait for GetCells with no timeout.
        let mut cell_hashes = Vec::new();
        for r in raws {
            if is_blob_tx(&r.0) {
                let cons = from_wire(r);
                let h = match xone_executor::tx::consensus_encoding(&cons) {
                    Ok(c) => keccak256(&c),
                    Err(_) => keccak256(&cons),
                };
                self.pending_cells.remove(&h);
                cell_hashes.push(h);
            }
        }
        // GetCells exists only from eth/72; an older peer delivers the whole sidecar and reads
        // code 0x14 as another message (or a snap one) and disconnects.
        if !cell_hashes.is_empty() && version >= 72 {
            // EIP-8070: provider or sampler is picked per transaction. A sampler's partial fetch
            // waits for two full-availability announcers (Hive `BlobTxAvailabilityFailure`).
            let custody = super::custody::current();
            let now = Instant::now().into_std();
            let mut ready = Vec::new();
            for h in cell_hashes {
                let (roll, extra) = super::custody::rolls();
                let mask = super::custody::fetch_mask(&custody, roll, extra);
                if let Some(d) = self.avail.delivered(peer, h, mask, now) {
                    ready.push(d);
                }
            }
            self.send_cell_fetches(super::custody::merge_fetches(ready));
        }
        if self.txs.admit() {
            let taken = ingress_filter(self.ingress, self.peers.is_trusted(&peer), raws.to_vec());
            if !taken.is_empty() {
                let hashes: Vec<_> = taken
                    .iter()
                    .map(|r| alloy_primitives::keccak256(&r.0))
                    .collect();
                self.pool.gossip_known(&peer, &hashes);
                let bad = self.pool.add_wire(&taken);
                self.charge_bad_txs(peer, bad);
            }
        }
    }

    fn best(&self) -> Option<PeerId> {
        let t = Instant::now();
        self.known
            .iter()
            .filter(|(id, _)| self.banned.get(*id).is_none_or(|u| *u <= t))
            .max_by_key(|(id, p)| (p.rank, p.cap.bps as u64, **id))
            .map(|(id, _)| *id)
    }

    fn rid(&mut self, peer: &PeerId) -> (u64, Option<u64>) {
        self.next_id += 1;
        let v = self.known.get(peer).map_or(100, |p| p.version);
        // public eth/66–72 and XDC eth/101 put a request id first.
        let id = (xone_net::eth::framing(v) == Framing::RequestId).then_some(self.next_id);
        (self.next_id, id)
    }

    fn cap(&self, peer: &PeerId) -> PeerCap {
        self.known.get(peer).map(|p| p.cap).unwrap_or_default()
    }

    fn record_ok(&mut self, peer: PeerId, bytes: usize, sent: Instant) {
        if let Some(p) = self.known.get_mut(&peer) {
            p.cap.record(bytes, sent.elapsed());
        }
        // positive reputation: a non-empty answer to our request keeps the peer's slot
        if bytes > 0 {
            self.peers.credit(&peer);
        }
    }

    fn record_timeout(&mut self, peer: PeerId) {
        if let Some(p) = self.known.get_mut(&peer) {
            p.cap.timeout();
        }
    }

    fn header_bytes(headers: &[Header]) -> usize {
        headers.iter().map(alloy_rlp::Encodable::length).sum()
    }

    fn body_bytes(bodies: &[BlockBody]) -> usize {
        bodies.iter().map(alloy_rlp::Encodable::length).sum()
    }

    /// the halt is reached; no more headers are asked.
    fn halted(&self) -> bool {
        let g = self.core.hist.read();
        self.halt.done(g.tip_number(), g.tip().header.timestamp)
    }

    /// Whether the canonical head is already under PoS (Engine API / `EngineSyncService`),
    /// where autonomous devp2p branch pulling and `adopt()` must never override the CL.
    fn is_pos_head(&self) -> bool {
        let spec = &self.core.spec;
        if !spec.ethereum_rules {
            return false;
        }
        let g = self.core.hist.read();
        let tip = g.tip();
        spec.is_post_merge(tip.header.number, tip.header.difficulty)
            || spec.is_shanghai_at(tip.header.number, tip.header.timestamp)
            || spec
                .eip7910
                .as_ref()
                .and_then(|e| e.terminal_total_difficulty)
                .is_some_and(|ttd| g.td >= ttd)
    }

    /// Starts a poll at the best peer when nothing is in flight.
    fn kick(&mut self) {
        if self.is_pos_head() {
            return;
        }
        if self.gate.stopped()
            || crate::syncstop::reached(&self.core, self.stop_at)
            || self.halted()
        {
            return;
        }
        if self.batch.is_some() {
            self.dispatch_bodies();
            return;
        }
        if !self.inflights.is_empty() {
            return;
        }
        if let Some(w) = self.take_deferred() {
            eprintln!(
                "chain: Stage::Sibling: asking {} for block {} {}, named by its vote while a request was open",
                short(&w.peer),
                w.number,
                w.hash
            );
            self.ask(w.peer, Origin::Hash(w.hash), Stage::Headers(w.hash));
            return;
        }
        let Some(peer) = self.best() else { return };
        let (_, head) = self.core.head();
        // geth only fetches when the peer is ahead. A disconnect of an earlier
        // Hive peer used to kick() a caught-up peer and send GetBlockHeaders
        // from our head, which panics the tester's GetHeaders at the chain tip
        // (InvalidTxs).
        if self.core.spec.ethereum_rules && self.known.get(&peer).is_some_and(|p| p.head == head) {
            return;
        }
        self.ask(peer, Origin::Hash(head), Stage::Headers(head));
    }

    /// A deferred sibling want whose peer is still connected and not set aside and whose block is still missing.
    fn take_deferred(&mut self) -> Option<Want> {
        use xone_sync::chain::ChainRead;
        while !self.deferred.is_empty() {
            let w = self.deferred.remove(0);
            let live = self.known.contains_key(&w.peer)
                && self
                    .banned
                    .get(&w.peer)
                    .is_none_or(|t| *t <= Instant::now());
            if live && self.core.chain.reader().header(w.hash).is_none() {
                return Some(w);
            }
        }
        None
    }

    /// The lowest block a branch switch may start above: the committed block (V2), or `BATCH` below the head
    /// where nothing is committed (V1 has no finality; geth takes the newer branch there as well).
    fn fork_floor(&self, head: u64) -> u64 {
        self.core
            .chain
            .committed()
            .map_or(head.saturating_sub(BATCH), |c| c.number)
    }

    /// Headers from `origin`, sized from this peer's measured capacity.
    fn ask(&mut self, peer: PeerId, origin: Origin, stage: Stage) {
        let (id, wire) = self.rid(&peer);
        let amount = self.cap(&peer).header_amount();
        let msg = Message::GetBlockHeaders {
            id: wire,
            query: GetHeaders {
                origin,
                amount,
                skip: 0,
                reverse: false,
            },
        };
        if self.inflights.contains_key(&peer) {
            return;
        }
        if self.peers.send(&peer, msg).is_ok() {
            let now = Instant::now();
            self.inflights.insert(
                peer,
                Inflight {
                    peer,
                    id,
                    stage,
                    deadline: now + REQUEST_TIMEOUT,
                    sent: now,
                },
            );
        }
    }

    /// The answer to `Stage::Fork`: the peer's chain from our committed block. A branch that leaves ours above
    /// it and ends above our head is fetched and adopted (`Core::adopt`).
    fn on_fork_headers(&mut self, peer: PeerId, headers: Vec<Header>) {
        if let Some(i) = self.inflights.remove(&peer) {
            self.record_ok(peer, Self::header_bytes(&headers), i.sent);
        }
        let (number, _) = self.core.head();
        let at = {
            let h = self.core.hist.read();
            branch_start(&headers, |n| h.hash_at(n), number)
        };
        let at = match at {
            Ok(at) => at,
            // the peer has not imported our newest block yet (it just left us, or another peer gave it to
            // us first): propagation lag, not an offence; geth does not drop a peer for a head it lacks
            // a sibling of our head at its height is not a longer branch (geth keeps its head for it too)
            Err("no branch: every header is ours" | "the branch does not end above our head") => {
                return
            }
            Err(why) => return self.ban(peer, why),
        };
        let branch = headers[at..].to_vec();
        let n = self.cap(&peer).body_count(branch.len());
        let (id, wire) = self.rid(&peer);
        let msg = Message::GetBlockBodies {
            id: wire,
            hashes: branch.iter().take(n).map(Header::hash).collect(),
        };
        if self.peers.send(&peer, msg).is_ok() {
            let now = Instant::now();
            self.inflights.insert(
                peer,
                Inflight {
                    peer,
                    id,
                    stage: Stage::Branch(branch),
                    deadline: now + REQUEST_TIMEOUT,
                    sent: now,
                },
            );
        }
    }

    /// The body of a sibling of our head, from the peer that voted for it.
    fn ask_sibling_body(&mut self, peer: PeerId, header: Header) {
        let (id, wire) = self.rid(&peer);
        let msg = Message::GetBlockBodies {
            id: wire,
            hashes: vec![header.hash()],
        };
        if self.peers.send(&peer, msg).is_ok() {
            let now = Instant::now();
            self.inflights.insert(
                peer,
                Inflight {
                    peer,
                    id,
                    stage: Stage::Sibling(Box::new(header)),
                    deadline: now + REQUEST_TIMEOUT,
                    sent: now,
                },
            );
        }
    }

    /// The bodies of a branch: adopted in one step, or the peer is set aside.
    async fn on_branch_bodies(
        &mut self,
        peer: PeerId,
        mut headers: Vec<Header>,
        bodies: Vec<BlockBody>,
    ) {
        if self.is_pos_head() {
            return;
        }
        headers.truncate(bodies.len());
        // nothing past the halt
        if let Some(i) = headers
            .iter()
            .position(|h| !self.halt.allows(h.number, h.timestamp))
        {
            headers.truncate(i);
            if headers.is_empty() {
                return;
            }
        }
        // `--synctarget`: a branch is adopted up to the target only, and not at all once it is held
        if let Some(t) = self.stop_at {
            if crate::syncstop::reached(&self.core, Some(t)) {
                return;
            }
            if let Some(i) = headers.iter().position(|h| h.hash() == t) {
                headers.truncate(i + 1);
            }
        }
        let blocks: Vec<_> = headers
            .into_iter()
            .zip(bodies)
            .map(|(h, b)| (h, to_body(b).0))
            .collect();
        let core = self.core.clone();
        let r = tokio::task::spawn_blocking(move || core.adopt(blocks, now()))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r.map_err(|e| e.to_string()));
        match r {
            Ok((dropped, added)) => {
                let (n, h, view) = {
                    let g = self.core.hist.read();
                    let tip = g.tip();
                    (
                        g.tip_number(),
                        (tip.hash, g.td),
                        (tip.header.number, tip.header.timestamp),
                    )
                };
                self.peers.set_head(h.0, h.1);
                self.peers.set_earliest(self.core.served_from());
                self.peers.set_head_view(view.0, view.1);
                self.progress.confirmed.store(false, Ordering::Relaxed);
                eprintln!(
                    "chain: adopted the branch of peer {}: {dropped} block(s) of ours dropped, {added} imported, head {n}",
                    short(&peer)
                );
                self.kick();
            }
            Err(e) => self.ban(peer, &format!("branch not adopted: {e}")),
        }
    }

    fn matches(&self, peer: &PeerId, id: Option<u64>) -> bool {
        self.inflights
            .get(peer)
            .is_some_and(|i| reply_matches(self.known.get(peer).map(|p| p.version), i.id, id))
    }

    /// Idle, not-banned peers, highest TD rank then measured throughput first.
    fn idle_peers(&self) -> Vec<PeerId> {
        let t = Instant::now();
        let mut v: Vec<_> = self
            .known
            .iter()
            .filter(|(id, _)| {
                !self.inflights.contains_key(*id) && self.banned.get(*id).is_none_or(|u| *u <= t)
            })
            .map(|(id, p)| (*id, p.rank, p.cap.bps as u64))
            .collect();
        v.sort_by_key(|x| (x.1, x.2));
        v.reverse();
        v.into_iter().map(|x| x.0).collect()
    }

    /// Ask every idle peer for a disjoint body range of the current batch.
    fn dispatch_bodies(&mut self) {
        let Some(batch) = self.batch.as_ref() else {
            return;
        };
        if batch.done() {
            return;
        }
        let inflight = self
            .inflights
            .values()
            .filter(|i| matches!(i.stage, Stage::Bodies(_)))
            .count();
        let mut left = MAX_BODY_PEERS.saturating_sub(inflight);
        for peer in self.idle_peers() {
            if left == 0 {
                break;
            }
            let n = self.cap(&peer).body_count(usize::MAX);
            let Some(batch) = self.batch.as_mut() else {
                break;
            };
            let Some((start, headers)) = batch.take_run(peer, n) else {
                break;
            };
            let (id, wire) = self.rid(&peer);
            let msg = Message::GetBlockBodies {
                id: wire,
                hashes: headers.iter().map(Header::hash).collect(),
            };
            if self.peers.send(&peer, msg).is_ok() {
                let now = Instant::now();
                self.inflights.insert(
                    peer,
                    Inflight {
                        peer,
                        id,
                        stage: Stage::Bodies(start),
                        deadline: now + REQUEST_TIMEOUT,
                        sent: now,
                    },
                );
                left -= 1;
            } else if let Some(b) = self.batch.as_mut() {
                b.release(&peer);
            }
        }
    }

    /// Import every contiguous filled prefix; a late range cannot jump ahead of a hole.
    async fn import_ready(&mut self, peer: PeerId) {
        let Some(batch) = self.batch.as_mut() else {
            return;
        };
        let (number, _) = self.core.head();
        while batch.next < batch.headers.len() && batch.headers[batch.next].number <= number {
            batch.next += 1;
        }
        let mut blocks = Vec::new();
        let mut senders = Vec::new();
        while batch.next < batch.headers.len() {
            let Some(b) = batch.got[batch.next].take() else {
                break;
            };
            let h = batch.headers[batch.next].clone();
            senders.push((h.number, batch.from[batch.next].unwrap_or(peer)));
            batch.next += 1;
            blocks.push((h, to_body(b).0));
        }
        let last = batch.headers.last().map(Header::hash);
        let done = batch.done();
        if done {
            self.batch = None;
        }
        if !blocks.is_empty() {
            if let Err(e) = self.import(blocks).await {
                // the sender of the first block above the head is the one whose body failed
                let (head, _) = self.core.head();
                let culprit = senders
                    .iter()
                    .find(|(n, _)| *n > head)
                    .map_or(peer, |(_, p)| *p);
                self.blame(culprit, &e.0, e.1);
                self.batch = None;
                return;
            }
        }
        let now = Instant::now();
        for i in self.inflights.values_mut() {
            i.deadline = i.deadline.max(now + REQUEST_TIMEOUT);
        }
        if done {
            if let Some(h) = last {
                if let Some(p) = self.idle_peers().into_iter().next() {
                    self.ask(p, Origin::Hash(h), Stage::Headers(h));
                }
            }
        } else {
            self.dispatch_bodies();
        }
        self.kick();
    }

    async fn import(&mut self, blocks: Vec<(Header, Body)>) -> Result<usize, (String, bool)> {
        let core = self.core.clone();
        let gate = self.gate.clone();
        let stop_at = self.stop_at;
        let halt = self.halt.clone();
        let txs: usize = blocks.iter().map(|(_, b)| b.transactions.len()).sum();
        let t0 = std::time::Instant::now();
        let s0 = xone_sync::timing::get();
        let r = tokio::task::spawn_blocking(move || {
            let now = now();
            let mut kept = Vec::new();
            for (h, b) in blocks {
                if gate.stopped()
                    || crate::syncstop::reached(&core, stop_at)
                    || !halt.allows(h.number, h.timestamp)
                {
                    break;
                }
                if core.hist.read().number_of(h.hash()) == Some(h.number) {
                    continue;
                }
                kept.push((h, b));
            }
            match core.import_run(kept, now) {
                Ok(n) => (n, None),
                Err(e) => (0, Some((e.to_string(), is_early(&e)))),
            }
        })
        .await
        .map_err(|e| (e.to_string(), false))?;
        let (head, _) = self.core.head();
        if r.0 > 0 {
            let (h, td, view) = {
                let g = self.core.hist.read();
                let tip = g.tip();
                (tip.hash, g.td, (tip.header.number, tip.header.timestamp))
            };
            self.peers.set_head(h, td);
            self.peers.set_earliest(self.core.served_from());
            self.peers.set_head_view(view.0, view.1);
            self.progress.confirmed.store(false, Ordering::Relaxed);
            eprintln!(
                "chain: imported {} blocks ({txs} transactions) in {} ms, head {head} ({})",
                r.0,
                t0.elapsed().as_millis(),
                xone_sync::timing::get().since(&s0)
            );
        }
        match r.1 {
            None => Ok(r.0),
            Some(e) => Err(e),
        }
    }

    async fn on_headers(&mut self, peer: PeerId, origin: B256, headers: Vec<Header>) {
        if let Some(i) = self.inflights.remove(&peer) {
            self.record_ok(peer, Self::header_bytes(&headers), i.sent);
        }
        let (number, head) = self.core.head();
        if let Some(first) = headers.first() {
            if first.hash() == origin
                && first.number == number
                && self.core.hist.read().is_head_sibling(first)
            {
                return self.ask_sibling_body(peer, first.clone());
            }
        }
        match headers.first().map(Header::hash) {
            None => {
                // not yet there, or our head is a block of ours that the network left (sealed, then the
                // round timed out and the next leader built on the block below it): ask from the committed
                // block for its branch; an answer that is all ours is the "not yet" case and costs nothing
                let floor = self.fork_floor(number);
                if origin == head && floor < number {
                    return self.ask(peer, Origin::Number(floor), Stage::Fork);
                }
                return self.set_aside(peer, "does not know our head yet", NOT_YET);
            }
            Some(h) if h != origin => return self.ban(peer, "answered from another block"),
            _ => {}
        }
        let all = &headers[1..];
        // a `NewBlock` may have moved the head while the request travelled
        let rest = &all[all.iter().take_while(|h| h.number <= number).count()..];
        if rest.is_empty() {
            if !all.is_empty() || origin != head {
                return;
            }
            // an empty continuation proves "caught up" only from a peer that advertises our head or a block
            // we already hold (its last announcement is older than a block another peer gave us first: geth
            // announces each block once, `eth/handler_eth.go`)
            let holds = |h: B256| h == head || self.core.hist.read().number_of(h).is_some();
            if self.known.get(&peer).is_none_or(|p| !holds(p.head)) {
                // it announced a head we do not have and serves nothing above ours: not imported yet, or
                // our head is a side block of its chain (a V1 fork of two sealers at one height); its
                // chain from below tells which
                let floor = self.fork_floor(number);
                if floor < number {
                    self.ask(peer, Origin::Number(floor), Stage::Fork);
                } else {
                    self.set_aside(peer, "advertises a head it does not serve yet", NOT_YET);
                }
                return;
            }
            self.progress.confirmed.store(true, Ordering::Relaxed);
            self.mark_verified(number);
            if self.txs.open() {
                eprintln!(
                    "chain: initial sync done at block {number}: taking transactions from peers ({} message(s) dropped before)",
                    self.txs.dropped
                );
            }
            return;
        }
        let linked = headers
            .windows(2)
            .all(|w| w[1].parent_hash == w[0].hash() && w[1].number == w[0].number + 1);
        if !linked {
            self.ban(peer, "headers do not link");
            return;
        }
        self.mark_verified(rest[rest.len() - 1].number);
        self.batch = Some(BodyBatch::new(rest.to_vec()));
        self.dispatch_bodies();
    }

    async fn on_bodies(&mut self, peer: PeerId, bodies: Vec<BlockBody>) {
        match self.inflights.remove(&peer) {
            Some(Inflight {
                stage: Stage::Bodies(start),
                sent,
                ..
            }) => {
                self.record_ok(peer, Self::body_bytes(&bodies), sent);
                if bodies.is_empty() {
                    if let Some(b) = self.batch.as_mut() {
                        b.release(&peer);
                    }
                    self.ban(peer, "no bodies");
                    self.dispatch_bodies();
                    return;
                }
                let mut bad = None;
                if let Some(b) = self.batch.as_mut() {
                    let end = b.reserved_of(&peer).map_or(start, |(_, e)| e);
                    b.release(&peer);
                    bad = b.fill(peer, start, end, bodies).err();
                }
                if let Some(i) = bad {
                    self.ban(
                        peer,
                        &format!("body {i} of the batch does not match its header"),
                    );
                }
                self.import_ready(peer).await;
            }
            Some(Inflight {
                stage: Stage::Branch(h),
                sent,
                ..
            }) => {
                self.record_ok(peer, Self::body_bytes(&bodies), sent);
                self.on_branch_bodies(peer, h, bodies).await;
            }
            Some(Inflight {
                stage: Stage::Sibling(h),
                sent,
                ..
            }) => {
                self.record_ok(peer, Self::body_bytes(&bodies), sent);
                if let Some(b) = bodies.into_iter().next() {
                    let core = self.core.clone();
                    let body = to_body(b).0;
                    let (n, hash) = (h.number, h.hash());
                    match tokio::task::spawn_blocking(move || core.import(*h, body, now())).await {
                        Ok(Err(e)) => self.ban(peer, &e.to_string()),
                        Ok(Ok(o)) => eprintln!(
                            "chain: Stage::Sibling: block {n} {hash} from {} imported: {o:?}",
                            short(&peer)
                        ),
                        Err(_) => {}
                    }
                }
            }
            _ => {}
        }
    }

    /// One receive line for every announcement or delivery, with the peer and both clocks.
    /// The `--debug.logslowblock` line is still written when that flag is set.
    fn log_receive(
        &self,
        how: &'static str,
        number: u64,
        hash: alloy_primitives::B256,
        peer: &PeerId,
    ) {
        // the first arrival of a block above the head, for `xone_head_block_received_timestamp_seconds`;
        // blocks at or below the head are not remembered, so old announcements take no room
        if number > self.core.head().0 {
            self.core
                .import_tallies
                .seen(hash, crate::observe::metrics::unix_ms());
        }
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| format!("{}.{:03}", d.as_secs(), d.subsec_millis()))
            .unwrap_or_else(|_| "?".into());
        eprintln!(
            "chain: received {how} number={number} hash={hash} peer={} t_mono_ms={} t_wall={wall}",
            short(peer),
            self.started.elapsed().as_millis()
        );
        if let Some(l) = slow::receive_line(
            self.core.slow_block,
            how,
            number,
            &hash.to_string(),
            &short(peer),
            self.started.elapsed(),
            SystemTime::now(),
        ) {
            eprintln!("{l}");
        }
    }

    /// a vote named a block we do not hold. Treat the sending peer as having
    /// announced that head and poll for the headers that follow ours, so the block is
    /// fetched from that peer instead of waiting for a later NewBlock.
    fn on_vote_block(&mut self, w: Want) {
        self.log_receive("BftVoteBlock", w.number, w.hash, &w.peer);
        if self.core.hist.read().number_of(w.hash).is_some() {
            return;
        }
        if let Some(p) = self.known.get_mut(&w.peer) {
            p.head = w.hash;
        }
        self.mark_claim(w.peer, w.number);
        self.progress.confirmed.store(false, Ordering::Relaxed);
        if is_sibling_vote(self.core.head().0, w.number) {
            // asked once: a block we hold as a side block (a push, an earlier fetch) or that a peer is already
            // bringing is not asked again for each vote that names it
            use xone_sync::chain::ChainRead;
            let asked = self.inflights.values().any(|i| match &i.stage {
                Stage::Headers(h) => *h == w.hash,
                Stage::Sibling(h) => h.hash() == w.hash,
                _ => false,
            });
            if !asked
                && self.core.chain.reader().header(w.hash).is_none()
                && self.inflights.contains_key(&w.peer)
            {
                // the peer answers one request at a time: `kick` asks for the sibling once the open request is
                // done (a vote that came while the connect-time header request was open was lost before)
                if self.deferred.len() < DEFERRED_WANTS
                    && !self.deferred.iter().any(|d| d.hash == w.hash)
                {
                    self.deferred.push(w);
                }
            } else if !asked && self.core.chain.reader().header(w.hash).is_none() {
                eprintln!(
                    "chain: Stage::Sibling: vote of {} names block {} {}, a sibling of our head; asking it by hash",
                    short(&w.peer),
                    w.number,
                    w.hash
                );
                self.ask(w.peer, Origin::Hash(w.hash), Stage::Headers(w.hash));
            }
        }
        self.kick();
    }

    fn drain_wants(&mut self) {
        for w in self.wants.take() {
            self.on_vote_block(w);
        }
    }

    async fn on_new_block(&mut self, peer: PeerId, nb: Box<xone_net::eth::NewBlock>) {
        self.log_receive(
            "NewBlock",
            nb.block.header.number,
            nb.block.header.hash(),
            &peer,
        );
        let rank = u64::try_from(nb.td).unwrap_or(u64::MAX);
        let h = nb.block.header;
        if let Some(p) = self.known.get_mut(&peer) {
            p.rank = p.rank.max(rank);
            p.head = h.hash();
        }
        self.mark_claim(peer, h.number);
        if self.is_pos_head() {
            return;
        }
        let (number, head) = self.core.head();
        // a V2 sibling of the head (geth `handler_eth.go`, `keepsV2Head`): executed on the head's parent and stored
        // beside the head; the producer votes on it ([`Core::take_siblings`])
        if h.number == number && self.core.hist.read().is_head_sibling(&h) {
            let body = Body {
                transactions: nb.block.transactions.iter().map(from_wire).collect(),
                uncles: nb.block.uncles,
                withdrawals: nb
                    .block
                    .withdrawals
                    .map(|w| w.into_iter().map(|r| r.0).collect()),
            };
            let core = self.core.clone();
            if let Ok(Err(e)) =
                tokio::task::spawn_blocking(move || core.import(h, body, now())).await
            {
                self.blame(peer, &e.to_string(), is_early(&e));
            }
            return;
        }
        if h.number <= number {
            return;
        }
        if h.parent_hash == head && h.number == number + 1 {
            let body = Body {
                transactions: nb.block.transactions.iter().map(from_wire).collect(),
                uncles: nb.block.uncles,
                withdrawals: nb
                    .block
                    .withdrawals
                    .map(|w| w.into_iter().map(|r| r.0).collect()),
            };
            if let Err(e) = self.import(vec![(h, body)]).await {
                self.blame(peer, &e.0, e.1);
            }
            return;
        }
        self.progress.confirmed.store(false, Ordering::Relaxed);
        self.kick();
    }

    async fn on_event(&mut self, ev: Event) {
        match ev {
            Event::Connected {
                peer,
                version,
                rank,
                head,
                ..
            } => {
                let wall = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| format!("{}.{:03}", d.as_secs(), d.subsec_millis()))
                    .unwrap_or_else(|_| "?".into());
                eprintln!(
                    "chain: received Status head={head} rank={rank} peer={} t_mono_ms={} t_wall={wall}",
                    short(&peer),
                    self.started.elapsed().as_millis()
                );
                eprintln!(
                    "chain: peer {} connected, eth/{version}, rank {rank}",
                    short(&peer)
                );
                self.known.insert(
                    peer,
                    Peer {
                        version,
                        rank,
                        head,
                        cap: PeerCap::default(),
                    },
                );
                // geth starts a header fetch only when the peer is ahead. Under Ethereum
                // rules a peer that advertised our exact head (eth/69 Status.latestHash)
                // must not get an immediate GetBlockHeaders: that request is wire code 19
                // and races Hive BlockRangeUpdateInvalid / NewPooledTxs.
                // Mark tx intake open the same way an empty continuation would (geth
                // acceptTxs when not syncing). XDC still polls for the caught-up proof.
                let (ours_n, ours) = self.core.head();
                // A fresh XDC chain (head = genesis) has no block above ours for a continuation to prove,
                // so a peer advertising our genesis is the caught-up proof; the first sealer would otherwise
                // wait forever (ops/devnet/gate-d.sh: x never sealed block 1).
                if self.is_pos_head()
                    || (head == ours
                        && (self.core.spec.ethereum_rules
                            || (ours_n == 0
                                && self.inflights.is_empty()
                                && self.batch.is_none()
                                && self.known.values().all(|p| p.head == ours))))
                {
                    let (number, _) = self.core.head();
                    self.progress.confirmed.store(true, Ordering::Relaxed);
                    self.mark_verified(number);
                    let _ = self.txs.open();
                } else {
                    self.kick();
                }
            }
            Event::Disconnected { peer } => {
                self.known.remove(&peer);
                self.drop_claim(&peer);
                self.forget_announced(&peer);
                // the proof was bound to a peer session
                self.progress.confirmed.store(false, Ordering::Relaxed);
                if self.inflights.remove(&peer).is_some() {
                    if let Some(b) = self.batch.as_mut() {
                        b.release(&peer);
                    }
                }
                self.kick();
            }
            Event::Message { peer, msg } => match msg {
                Message::BlockHeaders { id, headers } if self.matches(&peer, id) => {
                    match self.inflights.get(&peer).map(|i| &i.stage) {
                        Some(Stage::Headers(origin)) => {
                            let origin = *origin;
                            self.on_headers(peer, origin, headers).await;
                        }
                        Some(Stage::Fork) => self.on_fork_headers(peer, headers),
                        _ => {}
                    }
                }
                Message::BlockBodies { id, bodies } if self.matches(&peer, id) => {
                    if !bodies.is_empty() {
                        self.progress
                            .last_peer_block
                            .store(super::core::now(), Ordering::Relaxed);
                    }
                    self.on_bodies(peer, bodies).await;
                }
                Message::NewBlock(nb) => {
                    self.progress
                        .last_peer_block
                        .store(super::core::now(), Ordering::Relaxed);
                    self.on_new_block(peer, nb).await
                }
                // eth/69 BlockRangeUpdate (validated by the session): the peer's latest block
                // raises its rank, as a NewBlock's TD does before eth/69.
                Message::Opaque {
                    code: xone_net::eth::codes::BLOCK_RANGE_UPDATE,
                    item,
                } => {
                    if let Some((_, latest, hash)) = xone_net::eth::block_range(&item.0) {
                        if let Some(p) = self.known.get_mut(&peer) {
                            p.rank = p.rank.max(latest);
                            p.head = hash;
                        }
                        if latest > 0 {
                            self.mark_claim(peer, latest);
                        }
                    }
                }
                Message::NewBlockHashes(list) => {
                    // a message holds up to 10 MiB of entries (about 240,000): only the first
                    // `MAX_BLOCK_ANNOUNCES` are read, so one message is a bounded amount of work
                    let list = announces_read(&list);
                    for a in list {
                        self.log_receive("NewBlockHashes", a.number, a.hash, &peer);
                    }
                    if let Some(a) = list.iter().max_by_key(|a| a.number) {
                        let m = a.number;
                        if let Some(p) = self.known.get_mut(&peer) {
                            p.head = a.hash;
                        }
                        self.mark_claim(peer, m);
                        if m > self.core.head().0 {
                            self.progress.confirmed.store(false, Ordering::Relaxed);
                        }
                    }
                    self.kick();
                }
                Message::Transactions(raws) => {
                    self.on_txs(peer, &raws);
                }
                // only an answer to an open request is taken
                Message::PooledTransactions { id, txs } => {
                    if self
                        .tx_reqs
                        .answer(&peer, TxAsk::Pooled, id, Instant::now())
                    {
                        self.on_pooled(peer, &txs);
                    } else {
                        tracing::debug!(target: "chain", "unsolicited PooledTransactions from {} dropped", short(&peer));
                    }
                }
                Message::NewPooledHashes(ann) => {
                    self.on_announce(peer, &ann);
                }
                Message::Cells {
                    id,
                    hashes,
                    cells,
                    mask,
                } => {
                    if self.tx_reqs.answer(&peer, TxAsk::Cells, id, Instant::now()) {
                        self.on_cells(peer, &hashes, &cells, mask);
                    } else {
                        tracing::debug!(target: "chain", "unsolicited Cells from {} dropped", short(&peer));
                    }
                }
                // geth `Bfter.Vote`/`Timeout`/`SyncInfo` (`eth/bft/handler.go:187-229`): a validator verifies
                // and handles every BFT message of its peers. A node without `--mine` has no machine.
                Message::Bft(m) => {
                    if let Some(tx) = &self.bft {
                        forward_bft(tx, peer, m, &mut self.bft_dropped);
                    }
                }
                Message::Sub { sub, code, body } if sub.is_request(code) => {
                    // a full queue drops the request; the peer times out and asks again
                    let _ = self.snap.try_send((peer, sub, code, body));
                }
                _ => {}
            },
        }
    }

    async fn run(mut self, mut events: Receiver<Event>, mut stop: watch::Receiver<bool>) {
        let mut tick = interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                ev = events.recv() => match ev {
                    Some(ev) => {
                        self.on_event(ev).await;
                        self.drain_wants();
                    }
                    None => break,
                },
                _ = tick.tick() => {
                    self.drain_wants();
                    let now = Instant::now();
                    let expired: Vec<_> = self
                        .inflights
                        .values()
                        .filter(|i| i.deadline <= now)
                        .map(|i| i.peer)
                        .collect();
                    for p in expired {
                        self.record_timeout(p);
                        self.ban(p, "request timed out");
                    }
                    self.custody_tick(now);
                    let fallback = self.avail.expire(now.into_std());
                    self.send_cell_fetches(fallback);
                    // a quiet follower polls once a second: that is how it learns of blocks that no
                    // peer announced, and the empty answer is the caught-up proof
                    self.kick();
                }
            }
        }
    }
}

pub struct ChainService {
    core: Arc<Core>,
    rt: Handle,
    net: NetHandle,
    pool: Arc<PoolShared>,
    pub progress: Arc<Progress>,
    events: Option<Receiver<Event>>,
    bft: Option<Bft>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    gate: crate::diskguard::ImportGate,
    stop_at: Option<B256>,
    halt: Arc<crate::syncstop::Halt>,
    ingress: crate::config::TxIngress,
    /// `--p2p.maxupload`.
    budget: Option<Arc<super::upload_budget::UploadBudget>>,
    /// Shared with the producer: votes for a missing block.
    wants: BlockWants,
    /// The follower, the event pump and the data server are critical workers.
    supervisor: crate::lifecycle::Supervisor,
}

impl ChainService {
    pub fn with_supervisor(mut self, s: crate::lifecycle::Supervisor) -> Self {
        self.supervisor = s;
        self
    }

    pub fn with_gate(mut self, gate: crate::diskguard::ImportGate) -> Self {
        self.gate = gate;
        self
    }

    /// `--p2p.maxupload`: the daily budget for bodies, receipts and snap answers.
    pub fn with_upload_budget(mut self, b: Option<super::upload_budget::UploadBudget>) -> Self {
        self.budget = b.map(Arc::new);
        self
    }

    /// `--txpool.ingress`.
    pub fn with_ingress(mut self, ingress: crate::config::TxIngress) -> Self {
        self.ingress = ingress;
        self
    }

    /// `--synctarget`: import nothing above this block.
    pub fn with_stop_at(mut self, target: Option<B256>) -> Self {
        self.stop_at = target;
        self
    }

    /// `--halt.block` / `--halt.time`: import nothing past it.
    pub fn with_halt(mut self, halt: Arc<crate::syncstop::Halt>) -> Self {
        self.halt = halt;
        self
    }

    /// Shared with the producer so a vote for an unknown hash can fetch that block.
    pub fn with_wants(mut self, wants: BlockWants) -> Self {
        self.wants = wants;
        self
    }

    pub fn new(
        core: Arc<Core>,
        rt: Handle,
        net: NetHandle,
        pool: Arc<PoolShared>,
        events: Receiver<Event>,
        bft: Option<Bft>,
    ) -> Self {
        let progress = Arc::new(Progress::default());
        let (n, _) = core.head();
        progress.start.store(n, Ordering::Relaxed);
        progress.highest.store(n, Ordering::Relaxed);
        Self {
            core,
            rt,
            net,
            pool,
            progress,
            events: Some(events),
            bft,
            stop: watch::channel(false).0,
            task: None,
            gate: Default::default(),
            stop_at: None,
            halt: Default::default(),
            ingress: Default::default(),
            budget: None,
            wants: BlockWants::default(),
            supervisor: Default::default(),
        }
    }
}

impl Service for ChainService {
    fn name(&self) -> &str {
        "chain"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let mut events = self
            .events
            .take()
            .ok_or_else(|| ServiceError("chain service restarted".into()))?;
        let (snap, rx) = mpsc::channel(64);
        let sup = self.supervisor.clone();
        sup.task(
            &self.rt,
            "snap-server",
            SnapServer::new(self.core.clone(), self.net.peers.clone())
                .with_budget(self.budget.clone())
                .run(rx),
        );
        let f = Follower {
            snap,
            core: self.core.clone(),
            peers: self.net.peers.clone(),
            pool: self.pool.clone(),
            progress: self.progress.clone(),
            known: HashMap::new(),
            banned: HashMap::new(),
            started: Instant::now(),
            bad_txs: HashMap::new(),
            next_id: 0,
            pending_cells: HashSet::new(),
            avail: super::custody::Availability::default(),
            ann: Announced::default(),
            blob_sidecars: BlobSidecars::default(),
            pending_cell_replies: PendingCellReplies::default(),
            tx_reqs: TxRequests::default(),
            inflights: HashMap::new(),
            batch: None,
            bft: self.bft.take(),
            gate: self.gate.clone(),
            stop_at: self.stop_at,
            halt: self.halt.clone(),
            txs: TxIntake::default(),
            ingress: self.ingress,
            wants: self.wants.clone(),
            mark: Mark {
                verified: self.progress.highest.load(Ordering::Relaxed),
                claims: HashMap::new(),
                corroborated_claims: HashMap::new(),
            },
            bft_dropped: 0,
            deferred: Vec::new(),
        };
        // Data requests are answered by a task of their own; the follower gets the rest.
        let mut server = Server {
            core: self.core.clone(),
            peers: self.net.peers.clone(),
            pool: self.pool.clone(),
            serving: Arc::new(Semaphore::new(SERVING)),
            jobs: ServeJobs::new(SERVING + SERVE_QUEUE),
            budget: self.budget.clone(),
        };
        let (fwd, rest) = mpsc::channel(1024);
        let senders = self.core.senders.clone();
        sup.task(&self.rt, "peer-events", async move {
            while let Some(ev) = events.recv().await {
                // the senders of a block are recovered as it arrives, while the follower imports the
                // blocks before it (geth `SenderCacher`)
                if let Event::Message { msg, .. } = &ev {
                    let txs: Vec<Bytes> = match msg {
                        Message::BlockBodies { bodies, .. } => bodies
                            .iter()
                            .flat_map(|b| b.transactions.iter().map(from_wire))
                            .collect(),
                        Message::NewBlock(nb) => {
                            nb.block.transactions.iter().map(from_wire).collect()
                        }
                        _ => vec![],
                    };
                    senders.warm(txs);
                }
                match ev {
                    Event::Message {
                        peer,
                        msg:
                            m @ (Message::GetBlockHeaders { .. }
                            | Message::GetBlockBodies { .. }
                            | Message::GetReceipts { .. }
                            | Message::GetPooledTransactions { .. }
                            | Message::GetBlockAccessLists { .. }),
                    } => server.serve(&peer, &m),
                    ev => {
                        if fwd.send(ev).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        self.task = Some(sup.task(&self.rt, "follower", f.run(rest, self.stop.subscribe())));
        let (n, h) = self.core.head();
        eprintln!("chain: following from block {n} {h}");
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.send_replace(true);
        if let Some(t) = self.task.take() {
            // a block being imported finishes first; the node's own deadline bounds the wait
            let _ = self
                .rt
                .block_on(async { timeout(Duration::from_millis(1500), t).await });
        }
        match self.core.checkpoint() {
            Ok(Some(n)) => eprintln!("chain: state checkpoint of block {n} written"),
            Ok(None) => {}
            Err(e) => eprintln!("chain: no checkpoint written: {e}"),
        }
    }
}

/// Whether a reply that carries `got` answers the request `want` sent to a peer of `version`: a peer whose framing
/// has request ids (eth/101 and public eth/66 and later, the same rule as `rid`) must echo the id, a bare one
/// (eth/100, or a peer not yet known) must send none.
fn reply_matches(version: Option<u64>, want: u64, got: Option<u64>) -> bool {
    let v = version.unwrap_or(100);
    got == (xone_net::eth::framing(v) == Framing::RequestId).then_some(want)
}

/// True when the import failed only because the block's timestamp is ahead of our clock.
fn is_early(e: &super::core::CoreError) -> bool {
    use super::core::CoreError;
    use xone_consensus::verify::HeaderError;
    use xone_sync::chain::InsertError;
    matches!(
        e,
        CoreError::Insert {
            error: InsertError::Header(HeaderError::FutureBlock { .. }),
            ..
        }
    )
}

#[cfg(test)]
mod tests {
    /// geth #1567 parity: a block a few seconds ahead of our clock is dropped, its sender is not banned;
    /// any other import error still is.
    #[test]
    fn a_future_block_does_not_ban_its_sender() {
        use super::super::core::CoreError;
        use xone_consensus::verify::HeaderError;
        use xone_sync::chain::InsertError;
        let err = |e| CoreError::Insert {
            number: 5,
            error: InsertError::Header(e),
        };
        assert!(is_early(&err(HeaderError::FutureBlock {
            time: 12,
            now: 10
        })));
        assert!(!is_early(&err(HeaderError::InvalidVote)));
        assert!(!is_early(&CoreError::Inconsistent("x".into())));
    }

    use super::*;

    fn pid(b: u8) -> PeerId {
        PeerId::from([b; 64])
    }

    #[test]
    fn audit_a_reply_matches_the_framing_the_request_was_sent_with() {
        // eth/101 and public eth/66+ echo the id; eth/100 and an unknown peer send none
        for v in [101, 72, 69, 68, 66] {
            assert!(reply_matches(Some(v), 7, Some(7)), "eth/{v}");
            assert!(!reply_matches(Some(v), 7, Some(8)), "eth/{v} wrong id");
            assert!(!reply_matches(Some(v), 7, None), "eth/{v} no id");
        }
        for v in [Some(100), None] {
            assert!(reply_matches(v, 7, None));
            assert!(!reply_matches(v, 7, Some(7)));
        }
    }

    /// XDC-INT-03 (the geth bug: a request for block 0 never matched its reply and stayed queued). Here a reply
    /// matches by the request id of its framing, not by the origin number, and an in-flight request ends by its
    /// deadline or its peer leaving; and a request for block 0 is answered like any other.
    #[test]
    fn audit_xdc_int_03_a_request_for_block_zero_is_answered_and_matched_by_id_not_number() {
        let genesis = Header::default();
        let h = |n: u64| (n == 0).then(|| genesis.clone());
        let one = headers_answer(Some(0), 1, 0, false, h);
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].number, 0);
        // reverse from 0 stops after the genesis block
        assert_eq!(headers_answer(Some(0), 5, 0, true, h).len(), 1);
        // a bare (eth/100) reply matches whatever it holds, an id-framed one only its own id
        assert!(reply_matches(Some(100), 0, None));
        assert!(reply_matches(Some(101), 0, Some(0)));
        assert!(!reply_matches(Some(101), 0, None));
    }

    #[test]
    fn the_bft_channel_is_bounded_and_counts_drops() {
        // the producer is not reading; ten times the bound is sent
        let (tx, rx) = std::sync::mpsc::sync_channel(BFT_QUEUE);
        let mut dropped = 0;
        let msg = BftMessage::Timeout(xone_primitives::Timeout {
            round: 1,
            signature: Bytes::new(),
            gap_number: 0,
        });
        for _ in 0..10 * BFT_QUEUE {
            forward_bft(&tx, pid(9), msg.clone(), &mut dropped);
        }
        assert_eq!(rx.try_iter().count(), BFT_QUEUE);
        assert_eq!(dropped, 9 * BFT_QUEUE as u64);
        // drained: it takes messages again
        assert!(forward_bft(&tx, pid(9), msg, &mut dropped));
    }

    #[test]
    fn a_forged_announcement_is_bounded_and_dropped_with_its_peer() {
        // a NewBlockHashes entry with number u64::MAX
        let mut m = Mark::default();
        m.verified(100);
        m.claim(pid(1), u64::MAX, 100);
        assert_eq!(m.value(), 100 + MAX_AHEAD);
        // the peer serves nothing above our head and is set aside, or disconnects
        m.drop_claim(&pid(1));
        assert_eq!(m.value(), 100);
    }

    #[test]
    fn corroborated_peer_claims_lift_the_one_million_cap_while_single_forge_stays_bounded() {
        // mainnet catchup from ~65.1M to ~109.6M with multiple peers vs one rogue peer.
        let mut m = Mark::default();
        let head = 65_122_522;
        m.verified(head);
        m.claim(pid(1), 109_629_357, head);
        // Single peer remains capped at head + MAX_AHEAD.
        assert_eq!(m.value(), head + MAX_AHEAD);

        // Second independent peer corroborates mainnet tip.
        m.claim(pid(2), 109_629_356, head);
        assert_eq!(m.value(), 109_629_356);

        // One forged u64::MAX peer cannot push highestBlock above the highest honest peer (109_629_357).
        m.claim(pid(3), u64::MAX, head);
        assert_eq!(m.value(), 109_629_357);

        // Dropping the rogue and second honest peer restores single-peer bound, then verified head.
        m.drop_claim(&pid(3));
        m.drop_claim(&pid(2));
        assert_eq!(m.value(), head + MAX_AHEAD);
        m.drop_claim(&pid(1));
        assert_eq!(m.value(), head);
    }

    #[test]
    fn a_vote_for_an_unknown_far_block_does_not_latch_the_mark() {
        // the vote path (on_vote_block) uses the same per-peer claim
        let mut m = Mark::default();
        m.verified(500);
        m.claim(pid(2), 501, 500); // an honest peer one block ahead
        m.claim(pid(3), u64::MAX - 1, 500); // a forged vote number
        assert_eq!(m.value(), 500 + MAX_AHEAD);
        m.drop_claim(&pid(3));
        assert_eq!(m.value(), 501);
        // the block arrives and links: the verified number covers the claim
        m.verified(501);
        m.drop_claim(&pid(2));
        assert_eq!(m.value(), 501);
    }

    /// a body that does not match its header is refused at fill and attributed to its
    /// sender; bodies past the asked range are ignored; each slot records who filled it.
    #[test]
    fn batch_bodies_are_checked_and_attributed_per_slot() {
        let (a, b) = (PeerId::from([0xau8; 64]), PeerId::from([0xbu8; 64]));
        let body = |i: u8| BlockBody {
            transactions: vec![Raw(alloy_rlp::encode(Bytes::from(vec![i; 3])).into())],
            uncles: vec![],
            withdrawals: None,
        };
        let header = |bd: &BlockBody, n: u64| {
            let txs: Vec<_> = bd.transactions.iter().map(from_wire).collect();
            Header {
                number: n,
                tx_root: alloy_trie::root::ordered_trie_root_encoded(&txs),
                uncle_hash: keccak256(alloy_rlp::encode(&bd.uncles)),
                ..Header::default()
            }
        };
        let bodies: Vec<BlockBody> = (0..8u8).map(body).collect();
        let headers = bodies
            .iter()
            .zip(1u64..)
            .map(|(bd, n)| header(bd, n))
            .collect();
        let mut batch = BodyBatch::new(headers);
        assert!(bodies
            .iter()
            .zip(&batch.headers)
            .all(|(bd, h)| body_matches(h, bd)));
        let (sa, _) = batch.take_run(b, 4).unwrap_or_default();
        let (sb, _) = batch.take_run(a, 4).unwrap_or_default();
        assert_eq!((sa, sb), (0, 4));
        // A answers its slots 4..8 with a body that has the wrong transaction root at slot 5
        let mut wrong = bodies[4..8].to_vec();
        wrong[1] = body(99);
        assert_eq!(batch.fill(a, 4, 8, wrong), Err(5));
        assert_eq!(batch.from[4], Some(a));
        assert!(batch.got[5].is_none() && batch.from[5].is_none());
        // B answers 0..4 with extra bodies: those past its range are not taken
        assert_eq!(batch.fill(b, 0, 4, bodies[0..6].to_vec()), Ok(()));
        assert!((0..4).all(|i| batch.from[i] == Some(b)));
        assert!(batch.got[5].is_none());
        assert_eq!(batch.reserved_of(&a), Some((4, 8)));
    }

    /// unsolicited replies answer no request; the blob sidecars and the waiting cells stay
    /// within their bounds, time out and leave with their peer.
    #[test]
    fn blob_state_is_bounded_and_replies_must_be_solicited() {
        let (a, b) = (PeerId::from([1u8; 64]), PeerId::from([2u8; 64]));
        let t0 = Instant::now();
        let mut r = TxRequests::default();
        // nothing asked: every reply is unsolicited
        for i in 0..1000 {
            assert!(!r.answer(&a, TxAsk::Pooled, Some(i), t0));
            assert!(!r.answer(&a, TxAsk::Cells, Some(i), t0));
        }
        r.sent(a, TxAsk::Pooled, Some(7), t0);
        r.sent(a, TxAsk::Cells, None, t0);
        assert!(!r.answer(&b, TxAsk::Pooled, Some(7), t0), "another peer");
        assert!(!r.answer(&a, TxAsk::Cells, Some(7), t0), "another kind");
        assert!(!r.answer(&a, TxAsk::Pooled, Some(8), t0), "another id");
        assert!(r.answer(&a, TxAsk::Pooled, Some(7), t0));
        assert!(!r.answer(&a, TxAsk::Pooled, Some(7), t0), "answered once");
        assert!(
            !r.answer(&a, TxAsk::Cells, None, t0 + TX_REQUEST_TIMEOUT),
            "timed out"
        );
        for i in 0..100 {
            r.sent(a, TxAsk::Pooled, Some(i), t0);
        }
        assert_eq!(r.open[&a].len(), MAX_TX_REQUESTS_PER_PEER);
        r.forget(&a);
        assert!(!r.answer(&a, TxAsk::Pooled, Some(99), t0));
        // sidecars: bounded, oldest out
        let mut s = BlobSidecars::default();
        let h = |i: usize| keccak256(i.to_be_bytes());
        for i in 0..3 * MAX_BLOB_SIDECARS {
            s.insert(h(i), (vec![vec![1]], vec![vec![2]]));
        }
        assert_eq!(s.len(), MAX_BLOB_SIDECARS);
        assert!(!s.contains_key(&h(0)) && s.get(&h(3 * MAX_BLOB_SIDECARS - 1)).is_some());
        // waiting cells: bounded, timed out, removed with their peer
        let mut p = PendingCellReplies::default();
        let cell = |peer: PeerId, i: usize, at: Instant| PendingCell {
            peer,
            hash: h(i),
            cells: vec![Bytes::from_static(b"c")],
            mask: [0xff; 16],
            at,
        };
        for i in 0..10 * MAX_PENDING_CELL_REPLIES {
            p.push(cell(a, i, t0));
        }
        assert_eq!(p.len(), MAX_PENDING_CELL_REPLIES);
        p.push(cell(b, 0, t0 + PENDING_CELLS_TIMEOUT));
        p.forget(&b);
        assert_eq!(p.len(), MAX_PENDING_CELL_REPLIES - 1);
        p.push(cell(b, 1, t0 + PENDING_CELLS_TIMEOUT));
        let live = p.take(t0 + PENDING_CELLS_TIMEOUT);
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].peer, b);
        assert_eq!(p.len(), 0);
    }

    /// three times the per-peer cap, announced in several messages, keeps the state and
    /// every request at or below the caps; held and repeated hashes are not asked again; delivery,
    /// timeout and disconnect remove entries.
    #[test]
    fn announcement_state_is_bounded() {
        use xone_net::eth::NewPooledHashes;
        let peer = PeerId::from([3u8; 64]);
        let mut a = Announced::default();
        let hash = |i: usize| keccak256(i.to_be_bytes());
        let msg = |from: usize, n: usize| NewPooledHashes {
            types: vec![3u8; n].into(),
            sizes: vec![100; n],
            hashes: (from..from + n).map(hash).collect(),
            mask: None,
        };
        let t0 = Instant::now();
        let total = 3 * MAX_ANNOUNCED_PER_PEER;
        let per = 1000;
        let mut asked = 0;
        for from in (0..total).step_by(per) {
            let (take, _) = a.record(peer, &msg(from, per), t0, |_| false);
            assert!(take.len() <= MAX_ANNOUNCE_REQUEST);
            asked += take.len();
            assert!(a.len(&peer) <= MAX_ANNOUNCED_PER_PEER);
            assert!(a.order[&peer].len() <= MAX_ANNOUNCED_PER_PEER);
        }
        assert!(asked > 0);
        // at the cap: the oldest entries made room
        let mut b = Announced::default();
        for from in (0..total).step_by(MAX_ANNOUNCE_REQUEST) {
            b.record(peer, &msg(from, MAX_ANNOUNCE_REQUEST), t0, |_| false);
        }
        assert_eq!(b.len(&peer), MAX_ANNOUNCED_PER_PEER);
        assert!(!b.meta[&peer].contains_key(&hash(0)));
        assert!(b.meta[&peer].contains_key(&hash(total - 1)));
        // a repeated or pool-held hash is not asked again
        let (take, _) = b.record(peer, &msg(total - 10, 10), t0, |_| false);
        assert!(take.is_empty());
        let mut c = Announced::default();
        let (take, _) = c.record(peer, &msg(0, 10), t0, |h| *h == hash(0));
        assert_eq!(take.len(), 9);
        // delivery forgets, the order fallback follows
        c.delivered(&peer, &HashSet::from([hash(1)]));
        assert_eq!(c.len(&peer), 8);
        assert_eq!(c.nth(&peer, 0), Some(&hash(2)));
        // timeout: the next announcement after ANNOUNCE_TIMEOUT forgets the old entries
        let (_, gone) = c.record(peer, &msg(100, 1), t0 + ANNOUNCE_TIMEOUT, |_| false);
        assert_eq!(gone.len(), 8);
        assert_eq!(c.len(&peer), 1);
        // disconnect
        assert_eq!(c.forget(&peer), vec![hash(100)]);
        assert_eq!(c.len(&peer), 0);
    }

    /// a repeated `(peer, hash)` is queued once, and the queue stops at `MAX_BLOCK_WANTS`.
    #[test]
    fn block_wants_are_deduplicated_and_bounded() {
        let wants = BlockWants::default();
        let peer = PeerId::from([9u8; 64]);
        for _ in 0..3 {
            wants.push(peer, B256::repeat_byte(7), 42);
        }
        wants.push(PeerId::from([8u8; 64]), B256::repeat_byte(7), 42);
        assert_eq!(wants.take().len(), 2, "one want per (peer, hash)");
        for i in 0..MAX_BLOCK_WANTS + 10 {
            wants.push(peer, B256::from(alloy_primitives::U256::from(i)), 1);
        }
        assert_eq!(wants.take().len(), MAX_BLOCK_WANTS);
    }

    #[test]
    fn votes_for_an_unknown_hash_queue_a_fetch() {
        let wants = BlockWants::default();
        let peer = PeerId::from([9u8; 64]);
        let hash = B256::repeat_byte(7);
        assert!(
            wants.want_if_missing(None, peer, hash, 42),
            "a missing hash must be queued"
        );
        let got = wants.take();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].hash, hash);
        assert_eq!(got[0].number, 42);
        assert_eq!(got[0].peer, peer);
        assert!(
            !wants.want_if_missing(Some(42), peer, hash, 42),
            "a hash already held must not be queued"
        );
        assert!(wants.take().is_empty());
    }

    /// net2040 2026-11-16 round 890874: a vote for 0xd136d2 (block 897017, our head's height) was logged "requesting
    /// it" seven times and the block never came, because the poll asks from our head. A vote at the head's height
    /// is asked by hash; a vote above it is the poll's.
    #[test]
    fn a_vote_at_the_heads_height_is_a_sibling_to_fetch_by_hash() {
        assert!(is_sibling_vote(897_017, 897_017));
        assert!(!is_sibling_vote(897_017, 897_018));
        assert!(!is_sibling_vote(897_017, 897_016));
        assert!(!is_sibling_vote(0, 0));
    }

    #[tokio::test]
    async fn serving_jobs_are_bounded_and_dropping_cancels_the_queue() {
        let mut jobs = ServeJobs::new(3);
        let gate = Arc::new(Semaphore::new(0));
        let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // a flood: only the capacity is admitted, every job waits on the closed gate
        let mut admitted = 0;
        for _ in 0..100 {
            let (g, d) = (gate.clone(), done.clone());
            if jobs.try_spawn(|| async move {
                let _p = g.acquire_owned().await;
                d.fetch_add(1, Ordering::SeqCst);
            }) {
                admitted += 1;
            }
        }
        assert_eq!(admitted, 3);
        // admitted jobs complete once the gate opens, and free their tickets
        gate.add_permits(3);
        for _ in 0..100 {
            if done.load(Ordering::SeqCst) == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(done.load(Ordering::SeqCst), 3);
        let (g, d) = (Arc::new(Semaphore::new(0)), done.clone());
        assert!(jobs.try_spawn(|| async move {
            let _p = g.acquire_owned().await;
            d.fetch_add(1, Ordering::SeqCst);
        }));
        // dropping the set aborts the queued job: its ticket comes back, it never runs
        let admitted_sem = jobs.admitted.clone();
        drop(jobs);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(admitted_sem.available_permits(), 3);
        assert_eq!(done.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn a_limited_ingress_keeps_only_sign_transactions_of_untrusted_peers() {
        use crate::config::TxIngress;
        let raw = |to: alloy_primitives::Address| {
            let tx = xone_builder::txpool::special::SIGN_SELECTOR.to_vec();
            let fields: Vec<Vec<u8>> = vec![
                alloy_rlp::encode(0u64),
                alloy_rlp::encode(1u64),
                alloy_rlp::encode(21_000u64),
                alloy_rlp::encode(to),
                alloy_rlp::encode(0u64),
                alloy_rlp::encode(alloy_primitives::Bytes::from(tx)),
            ];
            let mut out = Vec::new();
            let len = fields.iter().map(Vec::len).sum();
            alloy_rlp::Header {
                list: true,
                payload_length: len,
            }
            .encode(&mut out);
            for f in fields {
                out.extend(f);
            }
            Raw(out.into())
        };
        let sign = raw(alloy_primitives::address!(
            "0000000000000000000000000000000000000089"
        ));
        let plain = raw(alloy_primitives::Address::repeat_byte(7));
        let both = || vec![sign.clone(), plain.clone()];
        assert_eq!(ingress_filter(TxIngress::All, false, both()).len(), 2);
        assert_eq!(ingress_filter(TxIngress::Trusted, true, both()).len(), 2);
        for (i, t) in [(TxIngress::Trusted, false), (TxIngress::None, true)] {
            let kept = ingress_filter(i, t, both());
            assert_eq!(kept.len(), 1, "{i:?}");
            assert_eq!(kept[0].0, sign.0);
        }
    }

    #[test]
    fn transactions_wait_for_the_initial_sync_and_stay_open() {
        let mut t = TxIntake::default();
        assert!(!t.admit());
        assert!(!t.admit());
        assert_eq!(t.dropped, 2);
        assert!(t.open());
        assert!(!t.open(), "said once");
        assert!(t.admit());
        assert_eq!(t.dropped, 2);
    }

    /// `n` linked headers from block 0 with `extra` bytes of extraData each.
    fn linked(n: u64, extra: usize) -> Vec<Header> {
        let mut out: Vec<Header> = Vec::new();
        for i in 0..n {
            let h = Header {
                number: i,
                parent_hash: out.last().map(Header::hash).unwrap_or_default(),
                extra_data: vec![7u8; extra].into(),
                ..Header::default()
            };
            out.push(h);
        }
        out
    }

    /// CertiK XDC-05: a request with a huge skip answers one header and reads at most one number past it, forward and
    /// reverse, whatever the amount: the step saturates and the next number is a miss or overflows.
    #[test]
    fn audit_xdc05_a_huge_skip_reads_one_header_and_stops() {
        let hs = linked(50, 10);
        for (start, reverse) in [(0u64, false), (40, true)] {
            for skip in [u64::MAX, u64::MAX - 1, 1 << 63] {
                let mut calls = 0;
                let out = headers_answer(Some(start), u64::MAX, skip, reverse, |n| {
                    calls += 1;
                    hs.get(n as usize).cloned()
                });
                assert_eq!(out.len(), 1, "skip {skip} reverse {reverse}");
                assert!(calls <= 2, "one read and at most one miss, no walk");
            }
        }
        assert!(headers_answer(None, 192, 0, false, |_| panic!("no read")).is_empty());
    }

    /// CertiK XDC-20: a `NewBlockHashes` of 300,000 entries is read as its first `MAX_BLOCK_ANNOUNCES`;
    /// a short list is read whole.
    #[test]
    fn audit_xdc20_a_long_block_announcement_is_cut() {
        let long = vec![0u8; 300_000];
        assert_eq!(announces_read(&long).len(), MAX_BLOCK_ANNOUNCES);
        assert_eq!(announces_read(&long[..3]).len(), 3);
        assert_eq!(
            announces_read(&long[..MAX_BLOCK_ANNOUNCES]).len(),
            MAX_BLOCK_ANNOUNCES
        );
        assert!(announces_read::<u8>(&[]).is_empty());
    }

    #[test]
    fn header_answers_are_bounded_by_count_and_by_bytes() {
        let bigs = linked(400, 300 * 1024);
        let big = |n: u64| bigs.get(n as usize).cloned();
        // large extraData: the byte budget stops the answer well before the count
        let out = headers_answer(Some(0), 192, 0, false, big);
        let bytes: usize = out.iter().map(alloy_rlp::Encodable::length).sum();
        assert!(!out.is_empty() && out.len() < 192, "{}", out.len());
        assert!(bytes <= SOFT_LIMIT, "{bytes}");
        // pagination continues from the next block
        let next = headers_answer(Some(out.len() as u64), 192, 0, false, big);
        assert_eq!(next[0].number, out.len() as u64);
        // a single header above the budget is still served alone
        let huges = linked(10, SOFT_LIMIT + 1);
        let huge = |n: u64| huges.get(n as usize).cloned();
        assert_eq!(headers_answer(Some(5), 10, 0, true, huge).len(), 1);
        // small headers: the count bound applies, with skip and reverse
        let smalls = linked(1001, 0);
        let small = |n: u64| smalls.get(n as usize).cloned();
        assert_eq!(headers_answer(Some(0), 500, 0, false, small).len(), 192);
        let rev: Vec<u64> = headers_answer(Some(10), 5, 2, true, small)
            .iter()
            .map(|h| h.number)
            .collect();
        assert_eq!(rev, vec![10, 7, 4, 1]);
        assert_eq!(headers_answer(Some(10), 5, 0, true, small).len(), 5);
    }

    #[test]
    fn header_answers_never_mix_branches() {
        // blocks 0..=4 of branch a, then 5..=9 of branch b that does not extend a's block 4
        let a = chain(0, 10, B256::ZERO, 1);
        let b = chain(5, 5, B256::repeat_byte(9), 2);
        let get = |n: u64| {
            if n < 5 {
                a.get(n as usize).cloned()
            } else {
                b.get(n as usize - 5).cloned()
            }
        };
        // forward from block 2 stops at the break instead of substituting branch b
        let fwd: Vec<u64> = headers_answer(Some(2), 10, 0, false, get)
            .iter()
            .map(|h| h.number)
            .collect();
        assert_eq!(fwd, vec![2, 3, 4]);
        // reverse from block 7 follows b's parents and stops where they leave the answer
        let rev: Vec<u64> = headers_answer(Some(7), 10, 0, true, get)
            .iter()
            .map(|h| h.number)
            .collect();
        assert_eq!(rev, vec![7, 6, 5]);
    }

    /// `n` headers from block `from`, each the child of the one before; `salt` makes a different branch.
    fn chain(from: u64, n: u64, parent: B256, salt: u8) -> Vec<Header> {
        let mut out: Vec<Header> = Vec::new();
        let mut p = parent;
        for i in from..from + n {
            let h = Header {
                number: i,
                parent_hash: p,
                extra_data: vec![salt].into(),
                ..Header::default()
            };
            p = h.hash();
            out.push(h);
        }
        out
    }

    /// `n` hashes and a store that holds the first `held` of them, each with `txs` transactions of 1 KiB.
    fn range(n: u8, held: u8, txs: usize) -> (Vec<B256>, impl FnMut(B256) -> Option<Body>) {
        let hashes: Vec<_> = (0..n).map(B256::repeat_byte).collect();
        let have: Vec<_> = hashes[..usize::from(held)].to_vec();
        let get = move |h: B256| {
            have.contains(&h).then(|| Body {
                transactions: vec![vec![7u8; 1024].into(); txs],
                ..Body::default()
            })
        };
        (hashes, get)
    }

    /// geth `ServiceGetBlockBodiesQuery` (`eth/protocols/eth/handlers.go:260-277`): a peer that holds
    /// none of the range answers an empty list, one that holds the first blocks answers those and stops
    /// at the first gap, and the answer is cut at the soft limit and at 1024 blocks.
    #[test]
    fn a_peer_that_does_not_hold_the_range_answers_an_empty_list() {
        let (hashes, none) = range(128, 0, 1);
        assert!(bodies_answer(&hashes, none).is_empty());
        assert!(receipts_answer(&hashes, 0, |_| None).0.is_empty());
        // about 1 MiB of receipts per block: the second crosses 2 MiB and is the last
        let big = |_| Some(vec![alloy_primitives::Bytes::from(vec![1u8; 1 << 20])]);
        assert_eq!(receipts_answer(&hashes, 0, big).0.len(), 2);
        // holds 3 of 128, then a gap: the 3, never a later one against an earlier hash
        let (hashes, three) = range(128, 3, 1);
        assert_eq!(bodies_answer(&hashes, three).len(), 3);
        // 100 blocks of just over 1 MiB: the second crosses 2 MiB, it is the last (geth: `bytes >= softResponseLimit` is
        // checked before the next lookup)
        let (hashes, big) = range(100, 100, 1024);
        let out = bodies_answer(&hashes, big);
        assert_eq!(out.len(), 2);
        // 2000 hashes: at most 1024 are looked up
        let hashes: Vec<_> = (0..2000u32)
            .map(|i| B256::left_padding_from(&i.to_be_bytes()))
            .collect();
        assert_eq!(
            bodies_answer(&hashes, |_| Some(Body::default())).len(),
            MAX_SERVE
        );
        assert_eq!(
            receipts_answer(&hashes, 0, |_| Some(vec![])).0.len(),
            MAX_SERVE
        );
    }

    /// The restart case of the gate D rehearsal: we hold 100..=103, the last of them our own block that the
    /// network left; the peer serves 100..=102 then its own 103', 104', 105'. The branch starts at 103' and
    /// is adopted; a branch that does not end above our head, a gap, or a foreign start are refused.
    #[test]
    fn a_longer_branch_is_found_above_our_committed_block() {
        let base = chain(100, 3, B256::repeat_byte(7), 0);
        let mut ours = base.clone();
        ours.extend(chain(103, 1, base[2].hash(), 1));
        let lookup = |n: u64| ours.iter().find(|h| h.number == n).map(Header::hash);
        let mut theirs = base.clone();
        theirs.extend(chain(103, 3, base[2].hash(), 2));
        assert_eq!(branch_start(&theirs, lookup, 103), Ok(3));
        // as long as ours: no switch
        assert!(branch_start(&theirs[..4], lookup, 103).is_err());
        // a header missing in the middle
        let mut gap = theirs.clone();
        gap.remove(4);
        assert_eq!(branch_start(&gap, lookup, 103), Err("headers do not link"));
        // not from our chain
        let foreign = chain(100, 6, B256::repeat_byte(9), 3);
        assert!(branch_start(&foreign, lookup, 103).is_err());
        // our own chain extended: the "branch" starts above our head and drops nothing
        let mut ext = ours.clone();
        ext.extend(chain(104, 1, ours[3].hash(), 1));
        assert_eq!(branch_start(&ext, lookup, 103), Ok(4));
    }
}

#[cfg(test)]
mod pooled_answer_tests {
    use super::*;
    use alloy_primitives::{Bytes, B256};

    fn h(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    fn raw(n: u8, len: usize) -> Bytes {
        Bytes::from(vec![n; len])
    }

    #[test]
    fn pooled_answer_omits_unknown_keeps_bytes_and_ids_order() {
        let known = raw(1, 4);
        let got = pooled_answer(&[h(1), h(9), h(2), h(1)], |x| {
            if x == h(1) {
                Some(known.clone())
            } else if x == h(2) {
                Some(raw(2, 3))
            } else {
                None
            }
        });
        assert_eq!(got.len(), 3);
        assert_eq!(got[0], to_wire(&known));
        assert_eq!(got[1], to_wire(&raw(2, 3)));
        assert_eq!(got[2], to_wire(&known));
        assert!(pooled_answer(&[h(9), h(8)], |_| None).is_empty());
    }

    #[test]
    fn pooled_answer_truncates_oversized_requests() {
        let hashes: Vec<B256> = (0..MAX_SERVE + 8)
            .map(|i| B256::from(alloy_primitives::U256::from(i as u64)))
            .collect();
        // every hash is known; only MAX_SERVE are served
        let got = pooled_answer(&hashes, |_| Some(raw(1, 1)));
        assert_eq!(got.len(), MAX_SERVE);
        // byte cap: first item always included, later ones stop at SOFT_LIMIT
        let big = raw(7, SOFT_LIMIT);
        let got = pooled_answer(&[h(1), h(2)], |x| {
            if x == h(1) {
                Some(big.clone())
            } else {
                Some(raw(8, 10))
            }
        });
        assert_eq!(got.len(), 1);
        assert_eq!(got[0], to_wire(&big));

        // Typed (EIP-2718) transactions must be RLP strings on the wire.
        let typed = raw(0x02, 8);
        let got = pooled_answer(&[h(1)], |_| Some(typed.clone()));
        assert_eq!(got, vec![to_wire(&typed)]);
        assert_ne!(got[0].0.as_ref(), typed.as_ref());
    }

    #[test]
    fn receipts_answer_skips_first_index_and_trims_an_oversized_block() {
        let hashes = [h(1), h(2)];
        let r = alloy_primitives::Bytes::from(vec![1u8; 32]);
        let block = vec![r.clone(), r.clone(), r.clone()];
        let (out, incomplete) = receipts_answer(&hashes, 2, |_| Some(block.clone()));
        assert!(!incomplete);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], receipts_wire(&[block[2].clone()]));
        assert_eq!(out[1], receipts_wire(&block));

        // ~12 MiB of receipts in one block: trim to the 10 MiB packet cap and mark incomplete.
        let huge: Vec<_> = (0..12)
            .map(|_| alloy_primitives::Bytes::from(vec![9u8; 1024 * 1024]))
            .collect();
        let (out, incomplete) = receipts_answer(&[h(1)], 0, |_| Some(huge.clone()));
        assert!(incomplete);
        assert_eq!(out.len(), 1);
        let items: Vec<Raw> = alloy_rlp::Decodable::decode(&mut out[0].0.as_ref()).unwrap();
        assert!(items.len() < 12);
        assert!(!items.is_empty());
        assert!(out[0].0.len() <= MAX_PACKET);
    }

    /// The prefix rule of `receipts_fit` as it was written: re-encode the whole prefix after each receipt.
    fn receipts_fit_reference(
        receipts: &[alloy_primitives::Bytes],
        size_limit: usize,
    ) -> Option<(Raw, bool)> {
        for (i, _) in receipts.iter().enumerate() {
            let encoded = receipts_wire(&receipts[..=i]);
            if encoded.0.len() > size_limit {
                if i == 0 {
                    return None;
                }
                return Some((receipts_wire(&receipts[..i]), true));
            }
        }
        Some((receipts_wire(receipts), false))
    }

    #[test]
    fn receipts_fit_takes_the_same_prefix_as_the_quadratic_rule() {
        // sizes cross the 55 / 56 byte list header boundary and the 255 / 256 one
        for n in [0usize, 1, 2, 3, 7, 40] {
            for len in [1usize, 20, 55, 56, 120, 300] {
                let rs: Vec<_> = (0..n)
                    .map(|i| alloy_primitives::Bytes::from(vec![u8::try_from(i).unwrap(); len]))
                    .collect();
                let total = receipts_wire(&rs).0.len();
                for limit in
                    (0..=total + 3)
                        .step_by(7)
                        .chain([total, total + 1, total - total.min(1)])
                {
                    assert_eq!(
                        receipts_fit(&rs, limit),
                        receipts_fit_reference(&rs, limit),
                        "n {n} len {len} limit {limit}"
                    );
                }
            }
        }
    }

    /// 20,000 receipts in one block: the whole prefix is not re-encoded for each receipt.
    #[test]
    fn receipts_fit_of_a_block_with_many_receipts_is_fast() {
        let rs: Vec<_> = (0..20_000u32)
            .map(|i| {
                let mut v = vec![0xa5u8; 120];
                v[..4].copy_from_slice(&i.to_be_bytes());
                alloy_primitives::Bytes::from(v)
            })
            .collect();
        let t = std::time::Instant::now();
        let (wire, cut) = receipts_fit(&rs, MAX_PACKET).unwrap();
        let took = t.elapsed();
        assert!(!cut);
        assert!(wire.0.len() > 2_000_000);
        // linear: milliseconds; the quadratic rule needed 3.4 s for 4,000 receipts in a debug build, so about 85 s here
        assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    }

    #[test]
    fn access_lists_answer_uses_an_empty_string_for_unknown_hashes() {
        let empty = Raw(alloy_primitives::Bytes::from_static(&[0x80]));
        let known = Raw(alloy_primitives::Bytes::from_static(&[0xc1, 0x80]));
        let got = access_lists_answer(&[h(1), h(9), h(2)], |x| {
            (x == h(1)).then(|| known.0.clone())
        });
        assert_eq!(got, vec![known, empty.clone(), empty]);
        assert!(access_lists_answer(&[], |_| None).is_empty());
    }

    #[test]
    fn small_fast_answers_do_not_shrink_the_request_size() {
        let mut c = PeerCap::default();
        let start = c.body_count(usize::MAX);
        for _ in 0..40 {
            c.record(40, Duration::from_millis(400));
        }
        assert_eq!(c.body_count(usize::MAX), start);
        c.record(40, Duration::from_secs(5));
        assert!(c.body_count(usize::MAX) <= start);
    }
}
