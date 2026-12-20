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
//! Header polls stay one at a time (a peer's fork search beside them); body ranges of a header batch are fetched from several
//! peers at once and imported in header order. Request sizes follow measured per-peer
//! throughput and RTT. No fork handling above what `Core` supports (the parent of a
//! block must be the head).

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Condvar, Mutex,
    },
    time::{Duration, SystemTime},
};

use alloy_primitives::{keccak256, Address, Bytes, B256};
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
#[cfg(feature = "pq-devnet")]
use xone_sync::chain::ChainRead;

use super::{
    core::{now, Core, FUTURE_WINDOW},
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
/// Jobs one peer may hold of [`SERVING`] + [`SERVE_QUEUE`], so one peer cannot take them all
/// (geth answers a peer's requests one at a time in its own loop).
const SERVE_PER_PEER: usize = 4;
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

/// The hashes of a `GetCells` that an answer can look at: the first
/// [`super::custody::MAX_SERVE_CELL_HASHES`]. A job copies only these.
fn cell_hashes(hashes: &[B256]) -> Vec<B256> {
    hashes[..hashes.len().min(super::custody::MAX_SERVE_CELL_HASHES)].to_vec()
}

/// The cell bytes one `Cells` answer may carry: [`SOFT_LIMIT`], or nothing once the
/// `--p2p.maxupload` budget is spent (the empty answer sends the peer elsewhere).
fn cells_soft_limit(budget: Option<&super::upload_budget::UploadBudget>) -> usize {
    if super::upload_budget::allows(budget) {
        SOFT_LIMIT
    } else {
        0
    }
}

/// The per-transaction cell lists of a `Cells` answer as one RLP list, charged to the budget.
fn cells_raw(
    cells: Vec<Vec<alloy_primitives::Bytes>>,
    budget: Option<&super::upload_budget::UploadBudget>,
) -> xone_net::eth::Raw {
    let raw = alloy_rlp::encode(&cells);
    super::upload_budget::charge(budget, raw.len());
    xone_net::eth::Raw(raw.into())
}

/// The hashes of a request that an answer can serve: the first [`MAX_SERVE`]. A job copies only these, not
/// the whole decoded list of up to about 317,000 hashes of a 10 MiB message.
fn served(hashes: &[B256]) -> Vec<B256> {
    hashes[..hashes.len().min(MAX_SERVE)].to_vec()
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
///
/// `elide` (an eth/72 or eth/73 peer, see [`elides_blobs`]): each type-3 wrapper goes out with
/// `blobs = []` ([`elide_blobs`]); the peer fetches the cells with `GetCells`.
fn pooled_answer(
    hashes: &[B256],
    elide: bool,
    mut get: impl FnMut(B256) -> Option<Bytes>,
) -> Vec<Raw> {
    let (mut out, mut bytes) = (vec![], 0);
    for h in hashes.iter().take(MAX_SERVE) {
        if bytes >= SOFT_LIMIT {
            break;
        }
        let Some(mut raw) = get(*h) else {
            continue;
        };
        if elide {
            raw = elide_blobs(&raw).unwrap_or(raw);
        }
        let wire = to_wire(&raw);
        bytes = bytes.saturating_add(wire.0.len());
        if !out.is_empty() && bytes > SOFT_LIMIT {
            break;
        }
        out.push(wire);
    }
    out
}

/// EIP-8070: a `PooledTransactions` answer to an eth/72 peer (and eth/73, which extends it)
/// elides the blob payload of each type-3 transaction. eth/66-71 and XDC eth/100-101 keep it.
pub(super) fn elides_blobs(version: u64) -> bool {
    matches!(version, 72 | 73 | xone_net::eth::sender_announce::VERSION)
}

/// The size to announce for pooled transaction `raw` to a peer of eth `version`: that of what
/// [`pooled_answer`] serves it, blobs elided for eth/72 and eth/73. A peer drops one whose
/// delivery differs from the announced size (geth, and [`Follower::announced_mismatch`]).
pub(super) fn announced_size(version: Option<u64>, raw: &[u8]) -> u32 {
    let elided = if version.is_some_and(elides_blobs) {
        elide_blobs(raw)
    } else {
        None
    };
    let n = elided.as_ref().map_or(raw.len(), |e| e.len());
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// A type-3 network wrapper of EIP-7594 version 1, `0x03 || rlp([tx_payload_body,
/// wrapper_version, blobs, commitments, cell_proofs])`, with `blobs` encoded as the empty list
/// (`0xc0`), as EIP-8070 puts it on eth/72. Commitments and cell proofs stay. `None` for any
/// other bytes: another type, the consensus encoding, a version 0 wrapper (eth/72 has none) or
/// bytes that do not parse.
fn elide_blobs(raw: &[u8]) -> Option<Bytes> {
    // one RLP item of `buf`, header included, and the rest
    fn item(buf: &[u8]) -> Option<(alloy_rlp::Header, &[u8], &[u8])> {
        let mut b = buf;
        let h = alloy_rlp::Header::decode(&mut b).ok()?;
        let len = (buf.len() - b.len()).checked_add(h.payload_length)?;
        let (one, rest) = (buf.get(..len)?, buf.get(len..)?);
        Some((h, one, rest))
    }
    let (&ty, rest) = raw.split_first()?;
    if ty != 3 {
        return None;
    }
    let (outer, all, tail) = item(rest)?;
    if !outer.list || !tail.is_empty() {
        return None;
    }
    let fields = &all[all.len() - outer.payload_length..];
    let (body_h, body, fields) = item(fields)?;
    let (version_h, version, fields) = item(fields)?;
    let (blobs_h, _, fields) = item(fields)?;
    let (commitments_h, commitments, fields) = item(fields)?;
    let (proofs_h, proofs, fields) = item(fields)?;
    if !body_h.list
        || version_h.list
        || version != [1u8]
        || !blobs_h.list
        || !commitments_h.list
        || !proofs_h.list
        || !fields.is_empty()
    {
        return None;
    }
    let payload_length = body.len() + version.len() + 1 + commitments.len() + proofs.len();
    let mut out = Vec::with_capacity(1 + 9 + payload_length);
    out.push(3);
    alloy_rlp::Header {
        list: true,
        payload_length,
    }
    .encode(&mut out);
    out.extend_from_slice(body);
    out.extend_from_slice(version);
    out.push(alloy_rlp::EMPTY_LIST_CODE);
    out.extend_from_slice(commitments);
    out.extend_from_slice(proofs);
    Some(out.into())
}

/// geth `maxPacketSize`: a mid-block receipt list is trimmed so one packet stays under 10 MiB
/// (`eth/protocols/eth/handler.go`).
const MAX_PACKET: usize = 10 * 1024 * 1024;
/// The bodies of all peers' branches held while they are joined over several answers.
const BRANCH_BYTES: usize = 4 * MAX_PACKET;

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

/// The `BlockAccessLists` answer from the lists kept in memory for the last executed blocks
/// ([`super::core::BAL_CACHE_BLOCKS`]). Each kept list was checked against its header's
/// `block_access_list_hash` when the block was executed. An older or unknown block is
/// unavailable (EIP-8159). With the `--p2p.maxupload` budget spent every block is unavailable;
/// the bytes of the answer are charged to the budget.
fn access_lists_served(
    core: &Core,
    hashes: &[B256],
    budget: Option<&super::upload_budget::UploadBudget>,
) -> Vec<Raw> {
    let lists = if super::upload_budget::allows(budget) {
        access_lists_answer(hashes, |h| core.hist.recent_bal(h))
    } else {
        access_lists_answer(hashes, |_| None)
    };
    super::upload_budget::charge(budget, alloy_rlp::Encodable::length(&lists));
    lists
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
    /// The highest block number backed by headers, not by an announcement ([`Mark::proven`]): the
    /// producer's "behind" gate. `highest` also carries per-peer claims, which any peer can send.
    pub proven: AtomicU64,
    /// An empty continuation from the best peer was seen at the current head.
    pub confirmed: AtomicBool,
    /// Unix seconds of the last block a peer sent (a `NewBlock` or a non-empty bodies
    /// answer); 0 before the first.
    pub last_peer_block: AtomicU64,
}

impl Progress {
    /// The producer's "behind" gate: headers, not announcements, show a block above `head` (148).
    pub fn ahead_of(&self, head: u64) -> bool {
        self.proven.load(Ordering::Relaxed) > head
    }
}

/// how far ahead of our head a single peer's uncorroborated announcement may raise
/// [`Progress::highest`]. A larger single-peer claim is cut to this until a linked header proves it
/// or another independent peer corroborates the higher tip.
const MAX_AHEAD: u64 = 1_000_000;

/// anti-overflow / anti-`u64::MAX` cap for corroborated multi-peer claims (>100M mainnet
/// catchup from low/mid heights without letting sybil peers report `u64::MAX`).
const MAX_CORROBORATED_AHEAD: u64 = 500_000_000;

/// the source of [`Progress::highest`]. Numbers proven by headers we hold (`verified`) only grow;
/// the top of a linked run a peer served (`linked`) and a number a peer only announced (NewBlockHashes, NewBlock, BlockRangeUpdate,
/// a vote) are tracked per peer and dropped when the peer leaves or is set aside.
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
    /// per peer, the top of a linked header run it served and we have not imported yet. Linkage is not a
    /// seal check, so the number leaves with its peer like a claim, but it counts in [`Mark::proven`].
    linked: HashMap<PeerId, u64>,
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

    fn linked(&mut self, peer: PeerId, n: u64) {
        let l = self.linked.entry(peer).or_default();
        *l = (*l).max(n);
    }

    fn drop_claim(&mut self, peer: &PeerId) {
        self.claims.remove(peer);
        self.corroborated_claims.remove(peer);
        self.linked.remove(peer);
    }

    fn value(&self) -> u64 {
        let base = self.claims.values().copied().fold(self.proven(), u64::max);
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

    /// [`Mark::value`] without the announced claims: a number no peer can raise by sending a message.
    fn proven(&self) -> u64 {
        self.linked.values().copied().fold(self.verified, u64::max)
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
    /// Headers from our committed block, asked of a peer that does not know our head; the pages joined so far
    /// (the next page starts with the last of them).
    Fork(Vec<Header>),
    /// The bodies of a peer's branch that leaves our chain above the committed block, and those of its first
    /// headers received so far (the next answer continues them).
    Branch(Vec<Header>, Vec<BlockBody>),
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

/// Whether a `Stage::Fork` answer that names no branch is only lag. Our own chain echoed back (the peer has not
/// imported our newest block yet, or holds a sibling of our head at its height) is not an offence (geth does
/// not drop a peer for a head it lacks): the peer is only rested, so `best()` polls another peer first
/// instead of asking the same one forever. Anything else is a ban.
fn fork_lag(why: &str) -> bool {
    matches!(
        why,
        "no branch: every header is ours" | "the branch does not end above our head"
    )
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
    /// The peer that sent the headers: only it vouched for them (the seals are checked at import).
    supplier: PeerId,
    /// Empty bodies answers since the last filled slot.
    empty: usize,
}

impl BodyBatch {
    fn new(headers: Vec<Header>, supplier: PeerId) -> Self {
        let n = headers.len();
        Self {
            headers,
            got: vec![None; n],
            from: vec![None; n],
            next: 0,
            reserved: HashMap::new(),
            supplier,
            empty: 0,
        }
    }

    fn done(&self) -> bool {
        self.next >= self.headers.len()
    }

    fn reserved_at(&self, i: usize) -> bool {
        self.reserved.values().any(|&(a, b)| i >= a && i < b)
    }

    /// Whether an unfilled, unreserved slot is left.
    fn has_run(&self) -> bool {
        (self.next..self.headers.len()).any(|i| self.got[i].is_none() && !self.reserved_at(i))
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
/// The requests the peer-events task hands to [`Server::serve`]; every other event goes on to
/// the follower.
fn for_server(m: &Message) -> bool {
    matches!(
        m,
        Message::GetBlockHeaders { .. }
            | Message::GetBlockBodies { .. }
            | Message::GetReceipts { .. }
            | Message::GetPooledTransactions { .. }
            | Message::GetBlockAccessLists { .. }
            | Message::GetCells { .. }
            | Message::GetCellsIndexed { .. }
    )
}

struct Server {
    core: Arc<Core>,
    peers: Peers,
    pool: Arc<PoolShared>,
    /// Header, body, receipts and pooled-transaction answers in work at once ([`SERVING`]).
    serving: Arc<Semaphore>,
    /// Admitted header, body, receipts and pooled-transaction jobs, in work or waiting for `serving`.
    jobs: ServeJobs,
    /// `--p2p.maxupload`: bodies and receipts count against it.
    budget: Option<Arc<super::upload_budget::UploadBudget>>,
    /// `--net.serve-cells` (or `--net.eth73`): answer `GetCells` from the held custody cells.
    /// Off by default: inbound `GetCells` then get no answer, as before.
    serve_cells: bool,
}

/// The bounded set of body and receipts jobs: at most [`SERVING`] + [`SERVE_QUEUE`] exist at once,
/// in work or waiting. The tasks belong to a `JoinSet`, so dropping the server (the end of the
/// event stream at shutdown) aborts every queued job instead of leaving it behind.
struct ServeJobs {
    admitted: Arc<Semaphore>,
    /// [`SERVE_PER_PEER`] tickets of each peer that holds a job.
    per_peer: HashMap<PeerId, Arc<Semaphore>>,
    tasks: tokio::task::JoinSet<()>,
}

impl ServeJobs {
    fn new(capacity: usize) -> Self {
        Self {
            admitted: Arc::new(Semaphore::new(capacity)),
            per_peer: HashMap::new(),
            tasks: tokio::task::JoinSet::new(),
        }
    }

    /// Runs `job` of `peer` holding one admission ticket and one of the peer's own; `false`
    /// (nothing spawned) when all are taken.
    fn try_spawn<F>(&mut self, peer: PeerId, job: impl FnOnce() -> F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        while self.tasks.try_join_next().is_some() {}
        self.per_peer
            .retain(|_, s| s.available_permits() < SERVE_PER_PEER);
        let Ok(own) = self
            .per_peer
            .entry(peer)
            .or_insert_with(|| Arc::new(Semaphore::new(SERVE_PER_PEER)))
            .clone()
            .try_acquire_owned()
        else {
            return false;
        };
        let Ok(ticket) = self.admitted.clone().try_acquire_owned() else {
            return false;
        };
        let fut = job();
        self.tasks.spawn(async move {
            fut.await;
            drop((ticket, own));
        });
        true
    }
}

impl Server {
    /// Answers a header, body or receipts request of a peer. Every answer is built on the serving pool.
    /// Bodies and receipts of old blocks are read from the segment files, which for 20,000-tx blocks is
    /// long: that read runs on a blocking thread of its own, and nothing of the follower is awaited, so
    /// a request waits neither for an import in progress nor for the import lock ([`Core::records`],
    /// the old-body serving fix).
    fn serve(&mut self, peer: &PeerId, msg: &Message) {
        let reply = match msg {
            Message::GetBlockHeaders { id, query } => {
                // Up to 192 store reads under the history lock: on the serving pool, not on the
                // peer-events task that also carries the BFT messages.
                let (id, query) = (*id, query.clone());
                return self.serve_blocking(*peer, move |core| {
                    let h = core.hist.read();
                    // A hash origin answers that exact header: a hash this node does not hold
                    // on its canonical chain (a side branch, or an index entry left by a reorg) gets
                    // an empty answer instead of the canonical block at the same height.
                    let start = match query.origin {
                        Origin::Number(n) => Some(n),
                        Origin::Hash(x) => h.header_by_hash(x).map(|hd| hd.number),
                    };
                    let headers =
                        headers_answer(start, query.amount, query.skip, query.reverse, |n| {
                            h.header_at(n).map(|s| s.into_owned())
                        });
                    Message::BlockHeaders { id, headers }
                });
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
                let (id, hashes, budget) = (*id, served(hashes), self.budget.clone());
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
                let (id, first_index, hashes) = (*id, *first_index, served(hashes));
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
            Message::GetCells { .. } | Message::GetCellsIndexed { .. } if !self.serve_cells => {
                return
            }
            // on the serving pool like every other answer: the custody lock is process-wide and
            // this task also carries the BFT messages
            Message::GetCells { id, hashes, mask } => {
                let (id, mask, budget) = (*id, *mask, self.budget.clone());
                let hashes = cell_hashes(hashes);
                return self.serve_blocking(*peer, move |_| {
                    let soft = cells_soft_limit(budget.as_deref());
                    let (hashes, cells) =
                        super::custody::held().shared_answer(&hashes, &mask, soft);
                    Message::Cells {
                        id,
                        hashes,
                        cells: cells_raw(cells, budget.as_deref()),
                        mask,
                    }
                });
            }
            Message::GetCellsIndexed {
                id,
                hashes,
                masks,
                mask_ids,
            } => {
                let (id, budget) = (*id, self.budget.clone());
                let (hashes, masks, mask_ids) =
                    (cell_hashes(hashes), masks.clone(), mask_ids.clone());
                return self.serve_blocking(*peer, move |_| {
                    let soft = cells_soft_limit(budget.as_deref());
                    let (hashes, cells, masks, mask_ids) =
                        super::custody::held().indexed_answer(&hashes, &masks, &mask_ids, soft);
                    Message::CellsIndexed {
                        id,
                        hashes,
                        cells: cells_raw(cells, budget.as_deref()),
                        masks,
                        mask_ids,
                    }
                });
            }
            Message::GetPooledTransactions { id, hashes } => {
                let (id, hashes, pool) = (*id, served(hashes), self.pool.clone());
                let elide = self.peers.eth_version(peer).is_some_and(elides_blobs);
                return self.serve_blocking(*peer, move |_| Message::PooledTransactions {
                    id,
                    txs: pooled_answer(&hashes, elide, |h| pool.raw_served(&h)),
                });
            }
            Message::GetBlockAccessLists { id, hashes } => {
                let (id, hashes, budget) = (*id, served(hashes), self.budget.clone());
                return self.serve_blocking(*peer, move |core| Message::BlockAccessLists {
                    id,
                    lists: access_lists_served(core, &hashes, budget.as_deref()),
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
        let admitted = self.jobs.try_spawn(peer, || async move {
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
    /// The EIP-8077 `(source, nonce)` of each outstanding hash a peer announced on the devnet
    /// version; it leaves with the hash's `meta` entry.
    origin: HashMap<PeerId, HashMap<B256, (Address, u64)>>,
}

impl Announced {
    fn meta_of(&self, peer: &PeerId) -> Option<&HashMap<B256, (u8, u64)>> {
        self.meta.get(peer)
    }

    /// The hash announced `index`-th among the outstanding ones of `peer`.
    fn nth(&self, peer: &PeerId, index: usize) -> Option<&B256> {
        self.order.get(peer)?.get(index).map(|(h, _)| h)
    }

    fn origin_of(&self, peer: &PeerId) -> Option<&HashMap<B256, (Address, u64)>> {
        self.origin.get(peer)
    }

    /// [`Self::record_with`] fetching every hash that is not held or outstanding.
    #[cfg(test)]
    fn record(
        &mut self,
        peer: PeerId,
        ann: &xone_net::eth::NewPooledHashes,
        now: Instant,
        held: impl Fn(&B256) -> bool,
    ) -> (Vec<(B256, u8)>, Vec<B256>) {
        self.record_with(peer, ann, now, held, |_, _| true)
    }

    /// Record an announcement and return `(to request, forgotten)`. A hash `held` (in the pool)
    /// or already outstanding from this peer is skipped, and so is the `i`-th hash of type `typ`
    /// when `wanted(i, typ)` is false (EIP-8077 nonce scheduling); at most
    /// [`MAX_ANNOUNCE_REQUEST`] are taken. The announced source and nonce of a taken hash are kept
    /// for the delivery check. Timed-out entries, and then the oldest ones beyond
    /// [`MAX_ANNOUNCED_PER_PEER`], are forgotten.
    fn record_with(
        &mut self,
        peer: PeerId,
        ann: &xone_net::eth::NewPooledHashes,
        now: Instant,
        held: impl Fn(&B256) -> bool,
        mut wanted: impl FnMut(usize, u8) -> bool,
    ) -> (Vec<(B256, u8)>, Vec<B256>) {
        let mut gone = self.expire(&peer, now);
        let meta = self.meta.entry(peer).or_default();
        let order = self.order.entry(peer).or_default();
        let origins = match (&ann.sources, &ann.nonces) {
            (Some(s), Some(n)) => Some((s, n)),
            _ => None,
        };
        let mut take = Vec::new();
        for (i, h) in ann.hashes.iter().enumerate() {
            if take.len() >= MAX_ANNOUNCE_REQUEST {
                break;
            }
            if meta.contains_key(h) || held(h) {
                continue;
            }
            let typ = ann.types.get(i).copied().unwrap_or(0);
            if !wanted(i, typ) {
                continue;
            }
            let size = ann.sizes.get(i).copied().unwrap_or(0);
            meta.insert(*h, (typ, size));
            if let Some((Some(s), Some(n))) = origins.map(|(s, n)| (s.get(i), n.get(i))) {
                self.origin.entry(peer).or_default().insert(*h, (*s, *n));
            }
            order.push((*h, now));
            take.push((*h, typ));
        }
        let over = order.len().saturating_sub(MAX_ANNOUNCED_PER_PEER);
        let mut origin = self.origin.get_mut(&peer);
        for (h, _) in order.drain(..over) {
            meta.remove(&h);
            if let Some(o) = origin.as_mut() {
                o.remove(&h);
            }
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
        let mut origin = self.origin.get_mut(peer);
        order
            .drain(..old)
            .map(|(h, _)| {
                meta.remove(&h);
                if let Some(o) = origin.as_mut() {
                    o.remove(&h);
                }
                h
            })
            .collect()
    }

    /// Forget the delivered `hashes` of `peer`.
    fn delivered(&mut self, peer: &PeerId, hashes: &HashSet<B256>) {
        if let Some(m) = self.meta.get_mut(peer) {
            m.retain(|h, _| !hashes.contains(h));
        }
        if let Some(m) = self.origin.get_mut(peer) {
            m.retain(|h, _| !hashes.contains(h));
        }
        if let Some(o) = self.order.get_mut(peer) {
            o.retain(|(h, _)| !hashes.contains(h));
        }
    }

    /// Forget everything of `peer`; returns the hashes it had outstanding.
    fn forget(&mut self, peer: &PeerId) -> Vec<B256> {
        self.meta.remove(peer);
        self.origin.remove(peer);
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
/// Blobs one cached transaction may carry on any fork: the largest per-transaction limit of
/// [`xone_evm::spec::max_blobs_per_tx`] (Prague, 9). The fork's own limit is applied before
/// caching, by [`super::pool::PoolShared::check_basics`].
const MAX_CACHED_BLOBS_PER_TX: usize = 9;
/// Commitment and proof bytes of the largest honest [`BlobSidecars`] entry across forks: a
/// version-1 Osaka sidecar of 6 blobs, one commitment and `CELLS_PER_EXT_BLOB` cell proofs per
/// blob, 48 bytes each (37152 bytes). A version-0 Prague one of 9 blobs, one commitment and one
/// proof each, is 864 bytes.
const MAX_HONEST_SIDECAR_BYTES: usize = 6 * (1 + xone_evm::kzg::CELLS_PER_EXT_BLOB) * 48;
/// Commitment and proof bytes [`BlobSidecars`] holds at most: [`MAX_BLOB_SIDECARS`] entries of
/// [`MAX_HONEST_SIDECAR_BYTES`], about 36 MiB. Honest traffic meets the entry cap first; no
/// delivery can make the cache hold more.
const MAX_BLOB_SIDECAR_BYTES: usize = MAX_BLOB_SIDECARS * MAX_HONEST_SIDECAR_BYTES;
/// Bytes of one EIP-7594 cell (`BYTES_PER_CELL`).
const CELL_BYTES: usize = 2048;
/// `Cells` replies waiting for their sidecar, and how long one waits.
const MAX_PENDING_CELL_REPLIES: usize = 256;
const PENDING_CELLS_TIMEOUT: Duration = Duration::from_secs(30);
/// Blobs of one transaction (geth `params.BlobTxMaxBlobs`): a waiting `Cells` entry holds at
/// most this many cells per asked column.
const MAX_CELL_BLOBS: usize = 6;
/// Cell bytes held by [`PendingCellReplies`], oldest out first: one full-mask answer of a
/// six-blob transaction (1.5 MiB) for each of the [`MAX_TX_REQUESTS_PER_PEER`] `GetCells` one
/// peer may have open, 48 MiB, well under the 384 MiB of 256 such entries.
const MAX_PENDING_CELL_BYTES: usize = MAX_TX_REQUESTS_PER_PEER * MAX_CELL_BLOBS * 128 * CELL_BYTES;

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
    open: HashMap<PeerId, VecDeque<OpenTxRequest>>,
}

/// An open request: its kind, id and send time, and for `GetCells` the hashes and mask asked.
type OpenTxRequest = (TxAsk, Option<u64>, Instant, Vec<B256>, [u8; 16]);

impl TxRequests {
    fn sent(&mut self, peer: PeerId, ask: TxAsk, id: Option<u64>, now: Instant) {
        self.push(peer, (ask, id, now, Vec::new(), [0; 16]));
    }

    /// Records a `GetCells` of `hashes` with `mask`.
    fn sent_cells(
        &mut self,
        peer: PeerId,
        id: Option<u64>,
        hashes: Vec<B256>,
        mask: [u8; 16],
        now: Instant,
    ) {
        self.push(peer, (TxAsk::Cells, id, now, hashes, mask));
    }

    fn push(&mut self, peer: PeerId, r: OpenTxRequest) {
        let q = self.open.entry(peer).or_default();
        q.push_back(r);
        while q.len() > MAX_TX_REQUESTS_PER_PEER {
            q.pop_front();
        }
    }

    /// Whether a reply of `ask` with `id` answers an open request of `peer`; that request closes.
    fn answer(&mut self, peer: &PeerId, ask: TxAsk, id: Option<u64>, now: Instant) -> bool {
        self.take(peer, ask, id, now).is_some()
    }

    /// The hashes and mask of the open `GetCells` of `peer` that a `Cells` with `id` answers;
    /// that request closes.
    fn answer_cells(
        &mut self,
        peer: &PeerId,
        id: Option<u64>,
        mask: [u8; 16],
        now: Instant,
    ) -> Option<Vec<B256>> {
        let q = self.open.get_mut(peer)?;
        q.retain(|(_, _, at, _, _)| now.saturating_duration_since(*at) < TX_REQUEST_TIMEOUT);
        let at = q
            .iter()
            .position(|(a, i, _, _, m)| *a == TxAsk::Cells && *i == id && *m == mask)?;
        q.remove(at).map(|(_, _, _, hashes, _)| hashes)
    }

    fn take(
        &mut self,
        peer: &PeerId,
        ask: TxAsk,
        id: Option<u64>,
        now: Instant,
    ) -> Option<OpenTxRequest> {
        let q = self.open.get_mut(peer)?;
        q.retain(|(_, _, at, _, _)| now.saturating_duration_since(*at) < TX_REQUEST_TIMEOUT);
        let at = q.iter().position(|(a, i, _, _, _)| *a == ask && *i == id)?;
        q.remove(at)
    }

    fn forget(&mut self, peer: &PeerId) {
        self.open.remove(peer);
    }
}

/// [`CellProofs`] by transaction hash, with the peer that delivered them, at most
/// [`MAX_BLOB_SIDECARS`] and [`MAX_BLOB_SIDECAR_BYTES`], oldest out first. Proofs of more than
/// [`MAX_CACHED_BLOBS_PER_TX`] blobs are not stored. The first delivery of a hash is kept: a later one
/// for the same hash does not replace it. Each entry also keeps the first other peer whose cells
/// failed against it, and the columns whose cells from another peer passed against it.
#[derive(Debug, Default)]
struct BlobSidecars {
    map: HashMap<B256, (CellProofs, PeerId, Option<PeerId>, u128)>,
    order: VecDeque<B256>,
    bytes: usize,
}

/// The commitment and proof bytes of one [`BlobSidecars`] entry.
fn cell_proofs_bytes((commitments, proofs): &CellProofs) -> usize {
    commitments.iter().chain(proofs).map(Vec::len).sum()
}

impl BlobSidecars {
    /// Stores the proofs of `h` as delivered by `from`. An entry that is already there stays.
    fn insert(&mut self, h: B256, v: CellProofs, from: PeerId) {
        if v.0.len() > MAX_CACHED_BLOBS_PER_TX {
            return;
        }
        if let std::collections::hash_map::Entry::Vacant(e) = self.map.entry(h) {
            self.bytes += cell_proofs_bytes(&v);
            e.insert((v, from, None, 0));
            self.order.push_back(h);
        }
        while self.order.len() > MAX_BLOB_SIDECARS || self.bytes > MAX_BLOB_SIDECAR_BYTES {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some((v, ..)) = self.map.remove(&old) {
                self.bytes -= cell_proofs_bytes(&v);
            }
        }
    }

    fn get(&self, h: &B256) -> Option<&CellProofs> {
        self.map.get(h).map(|(v, _, _, _)| v)
    }

    /// The cells of `h` that `sender` delivered do not match the stored proofs. Returns the peer
    /// at fault, if it is known: `sender` for its own proofs, or for columns `cols` whose cells from
    /// another peer already passed (the entry stays); for another peer's unconfirmed proofs, that
    /// peer once a second distinct sender's cells also fail (one disagreeing cell sender could
    /// otherwise drop an honest sidecar and its sender for free). The entry goes with that verdict.
    /// ponytail: two colluding cell senders still drop an honest sidecar before any column is
    /// confirmed; drop without disconnecting the proofs' sender if that shows.
    fn dispute(&mut self, h: &B256, sender: PeerId, cols: u128) -> Option<PeerId> {
        let (_, from, failed, confirmed) = self.map.get_mut(h)?;
        let from = *from;
        if from != sender && cols != 0 && cols & !*confirmed == 0 {
            return Some(sender);
        }
        let guilty = if from == sender {
            sender
        } else {
            match *failed {
                Some(f) if f != sender => from,
                _ => {
                    *failed = Some(sender);
                    return None;
                }
            }
        };
        self.remove(h);
        Some(guilty)
    }

    /// Cells of `cols` from a peer other than the proofs' sender passed: those proofs are good, and
    /// an earlier failing sender no longer counts toward blaming them.
    fn confirm(&mut self, h: &B256, sender: PeerId, cols: u128) {
        if let Some((_, from, failed, confirmed)) = self.map.get_mut(h) {
            if *from != sender {
                *confirmed |= cols;
                *failed = None;
            }
        }
    }

    fn remove(&mut self, h: &B256) {
        if let Some((v, ..)) = self.map.remove(h) {
            self.bytes -= cell_proofs_bytes(&v);
            self.order.retain(|x| x != h);
        }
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

/// [`PendingCell`]s, at most [`MAX_PENDING_CELL_REPLIES`] and [`MAX_PENDING_CELL_BYTES`] of
/// cells (oldest out first), each for at most [`PENDING_CELLS_TIMEOUT`], and none of a peer that
/// went.
#[derive(Debug, Default)]
struct PendingCellReplies {
    q: VecDeque<PendingCell>,
    bytes: usize,
}

/// Cell bytes of `c`.
fn pending_bytes(c: &PendingCell) -> usize {
    c.cells.iter().map(|b| b.len()).sum()
}

impl PendingCellReplies {
    fn push(&mut self, c: PendingCell) {
        self.bytes += pending_bytes(&c);
        self.q.push_back(c);
        while self.q.len() > MAX_PENDING_CELL_REPLIES || self.bytes > MAX_PENDING_CELL_BYTES {
            let Some(old) = self.q.pop_front() else { break };
            self.bytes -= pending_bytes(&old);
        }
    }

    /// Every entry not timed out, oldest first; the queue is left empty.
    fn take(&mut self, now: Instant) -> Vec<PendingCell> {
        self.bytes = 0;
        self.q
            .drain(..)
            .filter(|c| now.saturating_duration_since(c.at) < PENDING_CELLS_TIMEOUT)
            .collect()
    }

    /// Drops the entries timed out at `now`.
    fn expire(&mut self, now: Instant) {
        self.retain(|c| now.saturating_duration_since(c.at) < PENDING_CELLS_TIMEOUT);
    }

    fn forget(&mut self, peer: &PeerId) {
        self.retain(|c| c.peer != *peer);
    }

    fn retain(&mut self, keep: impl Fn(&PendingCell) -> bool) {
        self.q.retain(keep);
        self.bytes = self.q.iter().map(pending_bytes).sum();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.q.len()
    }
}

/// Validator-side Option B PQ epoch attestation signer (loaded from `--mine.pq-key` on pq-devnet
/// validator nodes). Signs deterministic epoch transition digests matching the validator's active
/// leaf in `PQRegistry` (`0x009b`).
#[cfg(feature = "pq-devnet")]
pub struct EpochAttestationSigner {
    candidate: alloy_primitives::Address,
    keys: Vec<xone_consensus::v2::hybrid::PqKey>,
}

#[cfg(feature = "pq-devnet")]
impl EpochAttestationSigner {
    pub fn new(
        candidate: alloy_primitives::Address,
        keys: Vec<xone_consensus::v2::hybrid::PqKey>,
    ) -> Self {
        Self { candidate, keys }
    }

    pub fn candidate(&self) -> alloy_primitives::Address {
        self.candidate
    }

    pub fn sign_for_leaf(
        &self,
        leaf: &xone_consensus::v2::pq_keys_root::ActiveKeyLeaf,
        digest: B256,
    ) -> Option<Vec<u8>> {
        if leaf.candidate != self.candidate {
            return None;
        }
        let key = self.keys.iter().find(|k| {
            k.id() == leaf.scheme_id && k.public_key().as_ref() == leaf.active_pk.as_slice()
        })?;
        key.sign(digest.as_slice()).ok()
    }
}

/// Record a verified Option B epoch proof into `Core::pq_epoch_proofs` for `eth_getPqEpochProof`.
#[cfg(feature = "pq-devnet")]
fn cache_pq_epoch_proof(core: &Core, proof: &xone_net::pq_epoch_proof::EpochProof) {
    let view = xone_rpc::api::PqEpochProofView {
        epoch: proof.epoch,
        circuit_version: proof.circuit_version,
        last_block_hash: proof.last_block_hash,
        headers_root: proof.headers_root,
        pq_keys_root: proof.pq_keys_root,
        proof: proof.proof.clone(),
    };
    let mut map = core
        .pq_epoch_proofs
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.insert(proof.epoch, view);
    while map.len() > 64 {
        let Some(&oldest) = map.keys().next() else {
            break;
        };
        map.remove(&oldest);
    }
}

/// PQ gossip for a `pq_devnet` chain spec: active from its `pqConsensusBlock`. Other chains get none.
#[cfg(feature = "pq-devnet")]
fn pq_gossip_for(spec: &xone_chainspec::ChainSpec) -> Option<super::pq_gossip::NodePqGossip> {
    if !spec.pq_devnet() {
        return None;
    }
    let fork = match spec.pq_consensus_block {
        xone_chainspec::ForkBlock::At(n) => n,
        _ => u64::MAX,
    };
    Some(super::pq_gossip::NodePqGossip::new(fork, spec.xdpos.epoch))
}

struct Follower {
    core: Arc<Core>,
    peers: Peers,
    pool: Arc<PoolShared>,
    progress: Arc<Progress>,
    known: HashMap<PeerId, Peer>,
    banned: HashMap<PeerId, Instant>,
    /// Peers whose fork answer was only lag ([`fork_lag`]), until when: `best()` polls them last. Unlike
    /// `banned`, a rested peer keeps its deferred wants, claims and body work.
    rested: HashMap<PeerId, Instant>,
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
    /// PQ consensus sidecars and epoch proofs of peers on the PQ devnet eth version.
    #[cfg(feature = "pq-devnet")]
    pq: Option<super::pq_gossip::NodePqGossip>,
    /// Option B off-critical-path epoch prover daemon (non-masternode full nodes only).
    #[cfg(feature = "pq-devnet")]
    epoch_prover: Option<Arc<super::pq_epoch_prover::EpochProverDaemon>>,
    /// Validator-side PQ epoch attestation signer (`--mine.pq-key` on validator nodes only).
    #[cfg(feature = "pq-devnet")]
    epoch_attestation_signer: Option<Arc<EpochAttestationSigner>>,
    /// Inbound validator epoch attestations collected over `0xe5`, bounded to 16 recent epochs.
    #[cfg(feature = "pq-devnet")]
    epoch_attestations: std::collections::BTreeMap<
        u64,
        std::collections::BTreeMap<alloy_primitives::Address, (u16, Vec<u8>)>,
    >,
    /// Epochs for which this validator already originated a `0xe5` attestation (bounded to 64).
    #[cfg(feature = "pq-devnet")]
    epoch_attested: std::collections::BTreeSet<u64>,
    /// Epochs for which this prover already enqueued an Option B proof job (bounded to 64).
    #[cfg(feature = "pq-devnet")]
    epoch_proved_or_queued: std::collections::BTreeSet<u64>,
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
    bft: Option<BftIntake>,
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
    /// BFT messages refused because the intake queue was full (or the peer's share of it).
    bft_dropped: u64,
    /// BFT messages dropped before the queue because they need a block far past the head ([`bft_far_ahead`]).
    bft_ahead: u64,
    /// BFT messages each peer handed the producer this second.
    bft_rate: BftRate,
    /// Sibling wants of votes that came while their peer had a request open, asked by `kick`.
    deferred: Vec<Want>,
    /// Blocks refused only for a timestamp ahead of our clock, kept to be imported once it arrives.
    future: FutureQueue,
    /// The clock the import rules read, unix seconds (a test sets its own).
    clock: fn() -> u64,
}

/// The bound of [`Follower::deferred`].
const DEFERRED_WANTS: usize = 16;

/// The bound of [`FutureQueue`]. A resource bound of this queue, not taken from the pin.
const FUTURE_PARKED: usize = 32;

/// A block that was refused only because its timestamp is ahead of our clock, with the peer that sent it.
struct Parked {
    header: Header,
    body: Body,
    peer: PeerId,
}

/// Blocks waiting for the clock, at most [`FUTURE_PARKED`], none further ahead than
/// [`FUTURE_WINDOW`] when kept. Each is handed out once, when `now >= timestamp`.
#[derive(Default)]
struct FutureQueue {
    held: Vec<Parked>,
}

impl FutureQueue {
    /// Keeps `p` for a retry; `false` when it is not kept: a block at or below our head `head`,
    /// one more than [`FUTURE_WINDOW`] ahead of `now`, one already held, or, with the queue
    /// full, one later than all held.
    fn park(&mut self, now: u64, head: u64, p: Parked) -> bool {
        let (number, time) = (p.header.number, p.header.timestamp);
        if number <= head || time > now.saturating_add(FUTURE_WINDOW) {
            return false;
        }
        let hash = p.header.hash();
        if self.held.iter().any(|q| q.header.hash() == hash) {
            return false;
        }
        if self.held.len() >= FUTURE_PARKED {
            let Some((i, last)) = self
                .held
                .iter()
                .map(|q| q.header.timestamp)
                .enumerate()
                .max_by_key(|(_, t)| *t)
            else {
                return false;
            };
            if last <= time {
                return false;
            }
            self.held.swap_remove(i);
        }
        self.held.push(p);
        true
    }

    /// The blocks whose time has come, lowest number first, removed. A block at or below `head` is stale and
    /// dropped without being returned.
    fn take_due(&mut self, now: u64, head: u64) -> Vec<Parked> {
        let mut due = Vec::new();
        for p in std::mem::take(&mut self.held) {
            if p.header.number <= head {
                continue;
            }
            if p.header.timestamp <= now {
                due.push(p);
            } else {
                self.held.push(p);
            }
        }
        due.sort_by_key(|p| p.header.number);
        due
    }
}

/// the transactions of a peer's `Transactions` message that `ingress` takes. A limited
/// ingress keeps only the sign transactions (to 0x89 or 0x90) of an untrusted peer, read from the
/// RLP before any sender recovery, so the validators' liveness never depends on the policy.
///
/// At most [`MAX_TXS_PER_MESSAGE`] are taken from one message: their decode and sender
/// recovery run serially on the follower task, and a 10 MiB message holds up to 163,840 of them.
fn ingress_filter(
    ingress: crate::config::TxIngress,
    trusted: bool,
    mut raws: Vec<Raw>,
) -> Vec<Raw> {
    raws.truncate(MAX_TXS_PER_MESSAGE);
    if ingress.takes(trusted) {
        return raws;
    }
    raws.into_iter()
        .filter(|r| xone_builder::txpool::special::raw_is_special(&from_wire(r)))
        .collect()
}

/// The transactions taken from one peer `Transactions` message. An honest sender packs about 100 KiB
/// per message (canonical `txsyncPackSize`, xOne `MAX_TX_PACKET_SIZE`), which is well under this many;
/// the rest of a larger message is dropped unread.
const MAX_TXS_PER_MESSAGE: usize = xone_builder::txpool::propagate::Q6_TXS;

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
/// This is the short hand-off channel behind [`BftIntake`]; the producer and the relay read it as before.
pub type Bft = std::sync::mpsc::SyncSender<(PeerId, BftMessage)>;

/// the bound of the [`BftIntake`] queue. 4096 messages is about 16 rounds of votes and timeouts of
/// 108 masternodes and 100 peers' SyncInfos; per peer the net layer already keeps at most 256.
pub const BFT_QUEUE: usize = 4096;

/// the bound of the hand-off [`Bft`] channel that [`BftIntake`] feeds in round-robin order. It holds a
/// couple of producer ticks (`INBOUND_PER_TICK` is 256), so the producer is never starved, while the
/// queue behind it, where the fairness applies, is the part that grows under a flood.
pub const BFT_HANDOFF: usize = 512;

/// BFT messages one peer may hold in the [`BftIntake`] queue at once: a quarter of it. A peer past it
/// is refused until the producer has taken some of its messages. An honest relay of a 108-node committee
/// sends about 216 votes and timeouts a round, so it stays far below this.
pub const BFT_PER_PEER_QUEUED: usize = BFT_QUEUE / 4;

/// the bound of the side lane of [`BftIntake`] that holds messages needing a block past the head: an eighth of
/// [`BFT_QUEUE`]. The node cannot judge such a message until it imports that block, so the lane is small and lossy.
const BFT_AHEAD_QUEUE: usize = BFT_QUEUE / 8;

/// messages one peer may hold in the side lane at once: a quarter of [`BFT_AHEAD_QUEUE`].
const BFT_AHEAD_PER_PEER: usize = BFT_AHEAD_QUEUE / 4;

/// BFT messages one peer may hand the producer per second. A committee of 108 sends about 108 votes and
/// 108 timeouts a round, so an honest relay stays far below this. It bounds the work one peer can cause;
/// [`BftIntake`] bounds the share of the queue it can hold, so a few peers together cannot crowd out the
/// rest either. Messages past it are dropped; the sender relays again or a SyncInfo carries
/// the certificate.
const BFT_PER_PEER_SEC: u32 = 1024;

/// A one-second window count per peer of the BFT messages handed to the producer.
#[derive(Default)]
struct BftRate(HashMap<PeerId, (Instant, u32)>);

impl BftRate {
    fn allow(&mut self, peer: PeerId, now: Instant) -> bool {
        // peers that left keep no entry for long
        if self.0.len() > 4096 {
            self.0
                .retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(1));
        }
        let (start, n) = self.0.entry(peer).or_insert((now, 0));
        if now.duration_since(*start) >= Duration::from_secs(1) {
            (*start, *n) = (now, 0);
        }
        *n += 1;
        *n <= BFT_PER_PEER_SEC
    }
}

/// What [`FairQueue::push`] did with a message.
#[derive(Debug, PartialEq, Eq)]
enum Pushed {
    /// queued, nothing else lost
    Queued,
    /// queued; the oldest message of the peer that held the most was dropped to make room
    Evicted,
    /// refused: the peer is at its own share, or the queue is full and the peer holds the most
    Refused,
}

/// The queue of BFT messages between the peers and the producer: one FIFO per peer, read round-robin.
/// - a peer holds at most `per_peer` messages, so a few peers cannot take the whole queue;
/// - when the queue is full, a message from a peer that holds less than the heaviest peer drops the
///   heaviest peer's oldest message (longest-queue drop), so a flooder loses its own messages first and an
///   honest relay with a few queued still gets in; a message from the heaviest peer itself is refused;
/// - the producer takes one message per peer in turn, so an honest vote waits behind at most one message of
///   every other peer, not behind everything a flooder queued before it.
///
/// A message that needs a block past the head goes to a second, smaller [`FairQueue`] (see [`Lanes`]).
struct FairQueue {
    cap: usize,
    per_peer: usize,
    len: usize,
    /// the queued messages of each peer, oldest first; only non-empty queues are kept
    queues: HashMap<PeerId, VecDeque<BftMessage>>,
    /// the peers in `queues`, in the order their next message is taken
    ring: VecDeque<PeerId>,
}

impl FairQueue {
    fn new(cap: usize, per_peer: usize) -> Self {
        Self {
            cap,
            per_peer,
            len: 0,
            queues: HashMap::new(),
            ring: VecDeque::new(),
        }
    }

    fn push(&mut self, peer: PeerId, m: BftMessage) -> Pushed {
        let own = self.queues.get(&peer).map_or(0, VecDeque::len);
        if own >= self.per_peer {
            return Pushed::Refused;
        }
        let mut out = Pushed::Queued;
        if self.len >= self.cap {
            // the heaviest peer; on a tie the incoming peer is the one refused
            let heaviest = self
                .queues
                .iter()
                .max_by_key(|(_, q)| q.len())
                .map(|(p, q)| (*p, q.len()));
            match heaviest {
                Some((victim, n)) if victim != peer && n > own => {
                    self.evict_oldest(victim);
                    out = Pushed::Evicted;
                }
                _ => return Pushed::Refused,
            }
        }
        match self.queues.get_mut(&peer) {
            Some(q) => q.push_back(m),
            None => {
                self.queues.insert(peer, VecDeque::from([m]));
                self.ring.push_back(peer);
            }
        }
        self.len += 1;
        out
    }

    fn evict_oldest(&mut self, peer: PeerId) {
        if let Some(q) = self.queues.get_mut(&peer) {
            q.pop_front();
            self.len -= 1;
            if q.is_empty() {
                self.queues.remove(&peer);
                self.ring.retain(|p| *p != peer);
            }
        }
    }

    /// the oldest message of the peer whose turn it is
    fn pop(&mut self) -> Option<(PeerId, BftMessage)> {
        let peer = self.ring.pop_front()?;
        let q = self.queues.get_mut(&peer)?;
        let m = q.pop_front()?;
        self.len -= 1;
        if q.is_empty() {
            self.queues.remove(&peer);
        } else {
            self.ring.push_back(peer);
        }
        Some((peer, m))
    }

    #[cfg(test)]
    fn queued(&self, peer: &PeerId) -> usize {
        self.queues.get(peer).map_or(0, VecDeque::len)
    }
}

/// The two lanes of the [`BftIntake`] queue. A message whose block is at or below the head ([`bft_past_head`]
/// false) goes to `now`; one that needs a block past the head goes to the small `ahead` lane. The producer takes
/// from `ahead` only when `now` is empty, so a message that needs a block past the head never delays one that
/// does not. The lane is the block number's, not a full judgement: a message at or below the head that the node
/// still cannot judge (a `gap_number` that is not a gap block, a QC hash it does not hold) goes to `now`, where
/// the per-peer share of [`FairQueue`] bounds it. The lane is chosen once, at [`BftIntake::offer`]: a message in
/// `ahead` whose block is imported later still waits for `now` to empty.
struct Lanes {
    now: FairQueue,
    ahead: FairQueue,
}

impl Lanes {
    fn new(cap: usize, per_peer: usize) -> Self {
        Self {
            now: FairQueue::new(cap, per_peer),
            ahead: FairQueue::new(BFT_AHEAD_QUEUE.min(cap), BFT_AHEAD_PER_PEER.min(per_peer)),
        }
    }

    fn push(&mut self, peer: PeerId, m: BftMessage, ahead: bool) -> Pushed {
        if ahead {
            self.ahead.push(peer, m)
        } else {
            self.now.push(peer, m)
        }
    }

    fn pop(&mut self) -> Option<(PeerId, BftMessage)> {
        self.now.pop().or_else(|| self.ahead.pop())
    }
}

struct IntakeShared {
    queue: Mutex<Lanes>,
    ready: Condvar,
    closed: AtomicBool,
}

/// The follower's side of the BFT queue to the producer. [`BftIntake::offer`] queues a peer's message in
/// a per-peer fair queue; a thread moves them, one peer at a time, into the short [`Bft`] hand-off channel that
/// the producer or the relay reads. Dropping it stops the thread.
pub struct BftIntake {
    shared: Arc<IntakeShared>,
}

impl BftIntake {
    /// a queue with no thread behind it; see [`BftIntake::spawn`]
    fn unpumped(cap: usize, per_peer: usize) -> Self {
        Self {
            shared: Arc::new(IntakeShared {
                queue: Mutex::new(Lanes::new(cap, per_peer)),
                ready: Condvar::new(),
                closed: AtomicBool::new(false),
            }),
        }
    }

    /// the intake of a node: [`BFT_QUEUE`] messages, [`BFT_PER_PEER_QUEUED`] per peer, drained into `tx`
    pub fn spawn(tx: Bft) -> Self {
        let this = Self::unpumped(BFT_QUEUE, BFT_PER_PEER_QUEUED);
        this.pump(tx);
        this
    }

    fn pump(&self, tx: Bft) {
        let shared = self.shared.clone();
        let run = move || 'run: loop {
            let mut next = {
                let mut q = shared.queue.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    if let Some(x) = q.pop() {
                        break x;
                    }
                    if shared.closed.load(Ordering::Relaxed) {
                        break 'run;
                    }
                    q = shared
                        .ready
                        .wait_timeout(q, Duration::from_secs(1))
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            };
            loop {
                match tx.try_send(next) {
                    Ok(()) => break,
                    // the producer is behind: wait for room, unless the node is going down
                    Err(std::sync::mpsc::TrySendError::Full(back)) => {
                        if shared.closed.load(Ordering::Relaxed) {
                            break 'run;
                        }
                        next = back;
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(std::sync::mpsc::TrySendError::Disconnected(_)) => break 'run,
                }
            }
        };
        if let Err(e) = std::thread::Builder::new()
            .name("bft-intake".into())
            .spawn(run)
        {
            eprintln!("chain: BFT intake thread did not start: {e}");
        }
    }

    /// queue one message of `peer`, in the `ahead` lane when it needs a block past the head. False when it was
    /// refused (the peer's share or the lane is full and the peer holds the most); true when it was queued,
    /// possibly in place of a flooder's oldest.
    pub fn offer(&self, peer: PeerId, m: BftMessage, ahead: bool) -> bool {
        let out = self
            .shared
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(peer, m, ahead);
        if out != Pushed::Refused {
            self.shared.ready.notify_one();
        }
        out != Pushed::Refused
    }
}

impl Drop for BftIntake {
    fn drop(&mut self) {
        self.shared.closed.store(true, Ordering::Relaxed);
        self.shared.ready.notify_all();
    }
}

/// How many epochs past the local head the block a BFT message needs may lie for the message to be queued.
/// Within this window a message can be judged once the node imports up to it; past it, the relay could only
/// forget it again. Senders are not scored: an honest peer that is ahead of a syncing node sends such messages.
/// Only blocks are counted, not rounds: a round advances with no new block while timeouts end a stalled round,
/// so a round window would refuse honest timeouts. A message with a far round whose gap block the node holds is
/// judged by the machine like any other.
const BFT_AHEAD_EPOCHS: u64 = 2;

/// The block the node must hold to judge `m`: the gap block of a vote or a timeout (its masternode set), the
/// QC block of a SyncInfo. The TC of a SyncInfo is left to the machine on purpose: a near-head QC with a far TC
/// gap is queued and judged, and `syncinfo::verify` refuses a TC gap that does not match with `GapMismatch`,
/// which scores the sender.
fn bft_needs(m: &BftMessage) -> u64 {
    match m {
        BftMessage::Vote(v) => v.gap_number,
        BftMessage::Timeout(t) => t.gap_number,
        BftMessage::SyncInfo(s) => s.highest_quorum_cert.proposed_block_info.number,
    }
}

/// True when `m` needs a block more than [`BFT_AHEAD_EPOCHS`] epochs of `epoch` blocks past `head`: such a
/// message is dropped before the intake queue, so it takes no queue slot and no consensus step.
fn bft_far_ahead(m: &BftMessage, head: u64, epoch: u64) -> bool {
    bft_needs(m) > head.saturating_add(epoch.max(1).saturating_mul(BFT_AHEAD_EPOCHS))
}

/// True when `m` needs a block past `head` ([`bft_needs`]): the relay cannot judge it until that block is
/// imported, so it waits in the `ahead` lane of the intake, behind every message whose block is at or below
/// the head.
fn bft_past_head(m: &BftMessage, head: u64) -> bool {
    bft_needs(m) > head
}

/// hand one BFT message to the intake queue, in the `ahead` lane when it needs a block past `head`
/// ([`bft_past_head`]). A refused message is dropped, as xOneGo's per-peer BFT queues do (`eth/xdpos2_bft.go`
/// `enqueueMessage`: "queue full ..., dropped"); the sender relays it again or a SyncInfo carries its
/// certificate. Returns false when it was dropped.
fn forward_bft(q: &BftIntake, peer: PeerId, m: BftMessage, head: u64, dropped: &mut u64) -> bool {
    let ahead = bft_past_head(&m, head);
    if q.offer(peer, m, ahead) {
        return true;
    }
    *dropped += 1;
    if dropped.is_power_of_two() {
        eprintln!(
            "chain: BFT queue to the producer refused a message ({BFT_QUEUE} queued at most, {BFT_PER_PEER_QUEUED} per peer); {dropped} message(s) dropped so far"
        );
    }
    false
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

    /// the top of a linked header run `peer` served: proven while the peer stays, dropped with it.
    fn mark_linked(&mut self, peer: PeerId, n: u64) {
        self.mark.linked(peer, n);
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

    /// The top of a live body batch counts as proven until the batch ends, whoever serves it (its header
    /// peer may leave while others serve the bodies).
    fn publish_mark(&self) {
        let batch = self
            .batch
            .as_ref()
            .and_then(|b| b.headers.last())
            .map_or(0, |h| h.number);
        self.progress
            .highest
            .store(self.mark.value().max(batch), Ordering::Relaxed);
        self.progress
            .proven
            .store(self.mark.proven().max(batch), Ordering::Relaxed);
    }

    /// An import error is the peer's fault unless the block is only early: a timestamp ahead of our clock
    /// passes later, and geth queues such a block instead of punishing its sender (see [`Self::park_early`]).
    fn blame(&mut self, p: PeerId, why: &str, early: bool) {
        if early {
            eprintln!(
                "chain: block from {} is ahead of our clock, not imported yet: {why}",
                short(&p)
            );
        } else {
            self.ban(p, why);
        }
    }

    /// Keeps blocks that were refused only for a timestamp ahead of our clock; [`Self::import_parked`] imports
    /// each once the clock reaches it. Nobody is blamed for them.
    fn park_early(&mut self, blocks: Vec<(Header, Body, PeerId)>) {
        let at = (self.clock)();
        let head = self.core.head().0;
        for (header, body, peer) in blocks {
            let (number, time) = (header.number, header.timestamp);
            if self.future.park(at, head, Parked { header, body, peer }) {
                eprintln!(
                    "chain: block {number} from {} parked until its time {time}",
                    short(&peer)
                );
            }
        }
    }

    /// Imports the parked blocks whose time has come, once each. One that no longer extends our head is left
    /// to the normal sync; one that fails now is judged like any other.
    async fn import_parked(&mut self) {
        let at = (self.clock)();
        let head = self.core.head().0;
        for p in self.future.take_due(at, head) {
            let (head, tip) = self.core.head();
            if p.header.number != head + 1
                || p.header.parent_hash != tip
                || !self.may_import(&p.header)
            {
                continue;
            }
            if let Err(e) = self.import(vec![(p.header, p.body)]).await {
                self.blame(p.peer, &e.0, e.1);
            }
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
        // a shorter set-aside never cuts a longer one short
        let until = Instant::now() + d;
        let t = self.banned.entry(p).or_insert(until);
        *t = (*t).max(until);
        self.drop_claim(&p);
        if self.inflights.remove(&p).is_some() {
            if let Some(b) = self.batch.as_mut() {
                b.release(&p);
            }
        }
    }

    /// `p` is set aside now: nothing is asked of it, and its transactions, announcements and
    /// `NewBlock` are not read until the set-aside ends.
    fn is_aside(&self, p: &PeerId) -> bool {
        self.banned.get(p).is_some_and(|t| *t > Instant::now())
    }

    /// Polls `p` after the others (`best()`); it keeps its claims, wants and body work.
    fn rest(&mut self, p: PeerId) {
        let now = Instant::now();
        self.rested.retain(|_, u| *u > now);
        self.rested.insert(p, now + NOT_YET);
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
        if ann.hashes.is_empty() || self.is_aside(&peer) {
            return;
        }
        self.pool.gossip_known(&peer, &ann.hashes, false);
        self.note_availability(peer, ann);
        let pool = self.pool.clone();
        let window = self.announce_nonce_window(ann);
        let (take, gone) = self.ann.record_with(
            peer,
            ann,
            Instant::now(),
            |h| pool.raw(h).is_some(),
            |i, typ| Self::announce_wanted(ann, &window, i, typ),
        );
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

    /// EIP-8077: the `(account nonce, pending nonce)` of the announced sources whose nonce may be
    /// judged (types 0x00-0x04, not held). The announced metadata is untrusted and its sources are
    /// chosen by the peer, so at most [`MAX_ANNOUNCE_REQUEST`] distinct sources are read, under one
    /// head state; empty unless the announcement carries sources and nonces.
    fn announce_nonce_window(
        &self,
        ann: &xone_net::eth::NewPooledHashes,
    ) -> HashMap<Address, (u64, u64)> {
        let Some(sources) = ann.sources.as_ref().filter(|_| ann.nonces.is_some()) else {
            return HashMap::new();
        };
        let mut who: Vec<Address> = ann
            .hashes
            .iter()
            .zip(sources)
            .enumerate()
            .filter(|(i, (h, _))| {
                let typ = ann.types.get(*i).copied().unwrap_or(0);
                xone_builder::txpool::announce::compares_account_nonce(typ)
                    && self.pool.raw(h).is_none()
            })
            .map(|(_, (_, s))| *s)
            .collect();
        who.sort_unstable();
        who.dedup();
        who.truncate(MAX_ANNOUNCE_REQUEST);
        self.pool.nonce_window(&who)
    }

    /// EIP-8077 fetch scheduling for the `i`-th announced hash of type `typ`: skip it when its
    /// nonce is below the account nonce of its source or far above the pending nonce
    /// ([`xone_builder::txpool::announce::skip`]; never for a frame transaction). A hash without
    /// a source, nonce or read nonce window is fetched.
    fn announce_wanted(
        ann: &xone_net::eth::NewPooledHashes,
        window: &HashMap<Address, (u64, u64)>,
        i: usize,
        typ: u8,
    ) -> bool {
        let (Some(source), Some(nonce)) = (
            ann.sources.as_ref().and_then(|s| s.get(i)),
            ann.nonces.as_ref().and_then(|n| n.get(i)),
        ) else {
            return true;
        };
        let Some(&(account, pending)) = window.get(source) else {
            return true;
        };
        xone_builder::txpool::announce::skip(typ, *nonce, account, pending).is_none()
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
            self.tx_reqs
                .sent_cells(d.peer, id, d.hashes.clone(), d.mask, Instant::now());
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
            out.push(xone_executor::tx::tx_hash(&c));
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

    /// The EIP-8077 `(source, nonce)` `peer` announced for the delivered `cons`, if it announced
    /// one on the devnet version. Looked up by hash only: the index fallback of
    /// [`Self::announced_meta`] could pair a delivery with another transaction's source.
    fn announced_origin(&self, peer: PeerId, cons: &[u8], wire: &[u8]) -> Option<(Address, u64)> {
        let slot = self.ann.origin_of(&peer)?;
        Self::tx_hash_candidates(cons, wire)
            .into_iter()
            .find_map(|h| slot.get(&h).copied())
    }

    fn remember_blob_sidecar(&mut self, peer: PeerId, cons: &[u8], wire: &[u8]) {
        xone_evm::kzg::warmup();
        let Some((_, commitments, proofs)) = xone_executor::tx::blob_sidecar(cons) else {
            return;
        };
        if commitments.is_empty() || proofs.is_empty() {
            return;
        }
        for h in Self::tx_hash_candidates(cons, wire) {
            self.blob_sidecars
                .insert(h, (commitments.clone(), proofs.clone()), peer);
        }
    }

    /// Frame transactions (type 6) to skip without a penalty: the chain schedules Bogota but the
    /// pool head is still before it, as on a node that syncs from a genesis before the fork while
    /// its peers, already at Bogota, gossip them. They are not a protocol violation there, and the
    /// pool could not decode them yet. A chain without Bogota still disconnects the sender.
    fn skip_frame_txs(&self) -> bool {
        !self.pool.frame_txs_on() && self.pool.frame_txs_scheduled()
    }

    fn on_pooled(&mut self, peer: PeerId, raws: &[Raw]) {
        // Check announcement metadata for the whole batch before any KZG work
        // so a size/type violation disconnects before Hive's ~2s read deadline.
        let skip_frames = self.skip_frame_txs();
        for (i, r) in raws.iter().enumerate() {
            let cons = from_wire(r);
            let typ = match cons.first() {
                Some(&b) if b < 0xc0 => b,
                _ => 0,
            };
            if typ == 6 && skip_frames {
                continue;
            }
            if typ == 6 && !self.pool.frame_txs_on() {
                // a chain without Bogota: type 6 is unknown, a client without EIP-8141 cannot decode it
                self.drop_protocol(peer, "frame transaction before Bogota");
                return;
            }
            let meta = self.announced_meta(peer, &cons, &r.0, i);
            // Compare only geth Size() with an 8-byte wiggle. Wire and consensus
            // lengths can sit within 8 bytes of a Size()+10 announcement and
            // would hide the violation.
            if Self::announced_mismatch(meta.as_ref(), typ, &[Self::geth_tx_size(&cons)]) {
                self.drop_protocol(peer, "announced transaction type or size mismatch");
                return;
            }
            // EIP-8077: a delivered source or nonce unlike the announced one is a protocol
            // violation of the announcer, handled as a wrong type or size
            if let Some(announced) = self.announced_origin(peer, &cons, &r.0) {
                let fetched = self.pool.announced_origin(&cons);
                if fetched
                    .is_some_and(|f| xone_builder::txpool::announce::origin_mismatch(announced, f))
                {
                    self.drop_protocol(peer, "announced transaction sender or nonce mismatch");
                    return;
                }
            }
        }
        let version = self.known.get(&peer).map(|p| p.version).unwrap_or(0);
        let profile = self.pool.frame_profile();
        for r in raws {
            let cons = from_wire(r);
            if skip_frames && cons.first() == Some(&6) {
                continue;
            }
            if cons
                .first()
                .copied()
                .is_some_and(xone_executor::tx::is_blob_type)
            {
                if let Err(e) = xone_executor::tx::check_blob_delivery_in(&cons, version, profile) {
                    self.drop_protocol(peer, &format!("blob delivery: {e}"));
                    return;
                }
                if self.pool.check_basics(&cons).is_ok() {
                    self.remember_blob_sidecar(peer, &cons, &r.0);
                }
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

    /// A `Cells` reply of `peer` to a `GetCells` of `asked`; entries for other hashes, or a
    /// second entry for one hash, are dropped.
    fn on_cells(
        &mut self,
        peer: PeerId,
        hashes: &[B256],
        cells: &Raw,
        mask: [u8; 16],
        asked: &[B256],
    ) {
        let per_tx = match decode_cells(cells, hashes.len()) {
            Ok(p) => p,
            Err(why) => {
                self.drop_protocol(peer, &format!("blob delivery: {why}"));
                return;
            }
        };
        let mut asked: HashSet<B256> = asked.iter().copied().collect();
        let max_cells = custody_indices(&mask).len() * MAX_CELL_BLOBS;
        for (hash, delivered) in hashes.iter().zip(per_tx.iter()) {
            if !asked.remove(hash) {
                continue;
            }
            if self.blob_sidecars.contains_key(hash) {
                if !self.verify_cell_delivery(peer, hash, delivered, mask) {
                    return;
                }
            } else if delivered.len() <= max_cells {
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
                self.blob_sidecars
                    .confirm(hash, peer, u128::from_le_bytes(mask));
                true
            }
            Err(e) => {
                // the proofs are not checked when they arrive without blobs, so a cell
                // that fails may be the fault of the peer that delivered the proofs
                match self
                    .blob_sidecars
                    .dispute(hash, peer, u128::from_le_bytes(mask))
                {
                    Some(blamed) => {
                        self.drop_protocol(blamed, &format!("blob delivery: invalid cells: {e}"));
                        blamed != peer
                    }
                    None => {
                        tracing::debug!(target: "xone_net::peer", "peer {peer}: cells of {hash} fail another peer's proofs: {e}");
                        true
                    }
                }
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
        self.pending_cell_replies.expire(now);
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
            self.tx_reqs
                .sent_cells(d.peer, id, d.hashes.clone(), d.mask, now);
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
        if raws.is_empty() || self.is_aside(&peer) {
            return;
        }
        let version = self.known.get(&peer).map(|p| p.version).unwrap_or(0);
        let profile = self.pool.frame_profile();
        let frames_on = self.pool.frame_txs_on();
        let kept: Vec<Raw>;
        let raws = if self.skip_frame_txs() && raws.iter().any(|r| from_wire(r).first() == Some(&6))
        {
            kept = raws
                .iter()
                .filter(|r| from_wire(r).first() != Some(&6))
                .cloned()
                .collect();
            if kept.is_empty() {
                return;
            }
            &kept[..]
        } else {
            raws
        };
        for r in raws {
            let cons = from_wire(r);
            if cons.first() == Some(&6) && !frames_on {
                // a chain without Bogota: type 6 is unknown, a client without EIP-8141 cannot decode it
                self.drop_protocol(peer, "frame transaction before Bogota");
                return;
            }
            if cons
                .first()
                .copied()
                .is_some_and(xone_executor::tx::is_blob_type)
            {
                if let Err(e) = xone_executor::tx::check_blob_delivery_in(&cons, version, profile) {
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
                // known before admission, so the broadcast it starts skips the sender; first sender
                // only of what the pool took, or refused junk would evict honest peers' credit
                self.pool.gossip_known(&peer, &hashes, false);
                let ip = self.peers.remote_ip(&peer);
                let (bad, admitted) = self.pool.add_wire(&peer, ip, &taken);
                self.pool.gossip_known(&peer, &admitted, true);
                self.charge_bad_txs(peer, bad);
            }
        }
    }

    /// The peer to poll: not banned, a rested one only when no other is left (it is still polled then, as
    /// before , so a validator with few peers keeps polling every tick).
    /// The peer to poll for headers: not set aside and with no request open.
    fn best(&self) -> Option<PeerId> {
        let t = Instant::now();
        self.known
            .iter()
            .filter(|(id, _)| {
                !self.inflights.contains_key(*id) && self.banned.get(*id).is_none_or(|u| *u <= t)
            })
            .max_by_key(|(id, p)| {
                let fresh = self.rested.get(*id).is_none_or(|u| *u <= t);
                (fresh, p.rank, p.cap.bps as u64, **id)
            })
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

    /// An import holds the follower: answers that came meanwhile wait in the queue, so no open request is
    /// timed out for the time it took. Each deadline moves by that time only: a reset to a full
    /// [`REQUEST_TIMEOUT`] on every `NewBlock` import would keep a silent peer's request open for ever.
    fn extend_deadlines(&mut self, since: Instant) {
        let d = since.elapsed();
        for i in self.inflights.values_mut() {
            i.deadline += d;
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

    /// Whether `h` may be imported now: the import gate (disk guard, `admin_pauseBlockProcessing`) is open,
    /// `--synctarget` is not held and `--halt.block` / `--halt.time` allow it. Every import path checks it
    /// (the two sibling paths did not).
    fn may_import(&self, h: &Header) -> bool {
        may_import(&self.gate, &self.core, self.stop_at, &self.halt, h)
    }

    /// A follower of `core` with no peers, for tests.
    #[cfg(test)]
    fn for_test(core: Arc<Core>) -> Self {
        let (peers, _) = Peers::new(
            xone_net::peers::Config::new("test", 1, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([7u8; 32]).unwrap_or_else(|e| panic!("{e}")),
        );
        let pool = Arc::new(PoolShared::new(core.clone()).unwrap_or_else(|e| panic!("{e}")));
        Self {
            snap: mpsc::channel(1).0,
            core,
            peers,
            pool,
            progress: Arc::default(),
            known: HashMap::new(),
            banned: HashMap::new(),
            rested: HashMap::new(),
            started: Instant::now(),
            bad_txs: HashMap::new(),
            next_id: 0,
            pending_cells: HashSet::new(),
            avail: super::custody::Availability::default(),
            ann: Announced::default(),
            blob_sidecars: BlobSidecars::default(),
            #[cfg(feature = "pq-devnet")]
            pq: None,
            #[cfg(feature = "pq-devnet")]
            epoch_prover: None,
            #[cfg(feature = "pq-devnet")]
            epoch_attestation_signer: None,
            #[cfg(feature = "pq-devnet")]
            epoch_attestations: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            epoch_attested: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            epoch_proved_or_queued: std::collections::BTreeSet::new(),
            pending_cell_replies: PendingCellReplies::default(),
            tx_reqs: TxRequests::default(),
            inflights: HashMap::new(),
            batch: None,
            bft: None,
            gate: Default::default(),
            stop_at: None,
            halt: Default::default(),
            txs: TxIntake::default(),
            ingress: Default::default(),
            wants: BlockWants::default(),
            mark: Mark::default(),
            bft_dropped: 0,
            bft_ahead: 0,
            bft_rate: BftRate::default(),
            deferred: Vec::new(),
            future: FutureQueue::default(),
            clock: now,
        }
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
        // an open by-hash ask for a block a vote named does not hold the header poll: a peer
        // that names a new unknown block in each round would otherwise starve it. Nor does a peer's fork
        // search (its pages or its branch bodies): a peer that feeds pages below our rising head would
        // hold it as long as it answers
        let (_, head) = self.core.head();
        let held = {
            let h = self.core.hist.read();
            self.inflights.values().any(|i| match i.stage {
                Stage::Headers(x) => x == head || h.number_of(x).is_some(),
                Stage::Fork(_) | Stage::Branch(..) => false,
                Stage::Bodies(_) | Stage::Sibling(_) => true,
            })
        };
        if held {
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
        // a want of a peer with an open request waits for it: the peer answers one request at a time
        while let Some(i) = self
            .deferred
            .iter()
            .position(|w| !self.inflights.contains_key(&w.peer))
        {
            let w = self.deferred.remove(i);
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
        // one request per peer, none to a peer set aside (a vote names its sender as the source)
        if self.inflights.contains_key(&peer)
            || self.banned.get(&peer).is_some_and(|t| *t > Instant::now())
        {
            return;
        }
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

    /// The answer to `Stage::Fork`: the peer's chain from our committed block, one page at a time. A branch that
    /// leaves ours above it and ends above our head is fetched and adopted (`Core::adopt`).
    fn on_fork_headers(&mut self, peer: PeerId, headers: Vec<Header>) {
        let mut joined = Vec::new();
        if let Some(i) = self.inflights.remove(&peer) {
            self.record_ok(peer, Self::header_bytes(&headers), i.sent);
            if let Stage::Fork(j) = i.stage {
                joined = j;
            }
        }
        // a next page starts with the last header joined so far, and must add to it. The page is asked by number,
        // so an honest peer that reorged between the two pages answers from another block: that is lag, not a
        // fault. The joined pages are dropped and the peer rested; the next poll starts the search again
        if let Some(last) = joined.last() {
            if headers.first().map(Header::hash) != Some(last.hash()) {
                return self.rest(peer);
            }
            if headers.len() < 2 {
                return self.rest(peer);
            }
            joined.extend(headers.into_iter().skip(1));
        } else {
            joined = headers;
        }
        let headers = joined;
        let (number, _) = self.core.head();
        let at = {
            let h = self.core.hist.read();
            branch_start(&headers, |n| h.hash_at(n), number)
        };
        let at = match at {
            Ok(at) => at,
            // our own chain echoed back up to our head, or a sibling of our head, is only lag: the
            // peer is only rested. A run that does not pass our head (the committed block lags the head by more
            // than a page, or the branch is longer than a page) is joined with the next page, asked from its
            // last header
            Err(why) if fork_lag(why) => {
                let last = headers[headers.len() - 1].number;
                let all_ours = why == "no branch: every header is ours";
                if last < number || (last == number && !all_ours && headers.len() > 1) {
                    return self.ask(peer, Origin::Number(last), Stage::Fork(headers));
                }
                return self.rest(peer);
            }
            Err(why) => return self.ban(peer, why),
        };
        self.ask_branch(peer, headers[at..].to_vec(), Vec::new());
    }

    /// The bodies of `branch` after the `got` ones already received.
    fn ask_branch(&mut self, peer: PeerId, branch: Vec<Header>, got: Vec<BlockBody>) {
        let (number, _) = self.core.head();
        let rest = &branch[got.len()..];
        // at least up to the first block above our head: fewer is not a longer chain and cannot be adopted
        let above = rest
            .iter()
            .position(|h| h.number > number)
            .map_or(rest.len(), |i| i + 1);
        let n = self
            .cap(&peer)
            .body_count(rest.len())
            .max(above)
            .min(MAX_SERVE);
        let (id, wire) = self.rid(&peer);
        let msg = Message::GetBlockBodies {
            id: wire,
            hashes: rest.iter().take(n).map(Header::hash).collect(),
        };
        if self.peers.send(&peer, msg).is_ok() {
            let now = Instant::now();
            self.inflights.insert(
                peer,
                Inflight {
                    peer,
                    id,
                    stage: Stage::Branch(branch, got),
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

    /// The bodies of a branch, after the `got` ones of earlier answers: adopted in one step once they reach
    /// above our head, the rest asked while the peer still sends some, or the peer is set aside.
    async fn on_branch_bodies(
        &mut self,
        peer: PeerId,
        mut headers: Vec<Header>,
        mut got: Vec<BlockBody>,
        bodies: Vec<BlockBody>,
    ) {
        if self.is_pos_head() {
            return;
        }
        let fresh = !bodies.is_empty();
        // each body is checked against its header before it is held, and the held bytes are capped
        let at = got.len().min(headers.len());
        if let Some(i) = headers[at..]
            .iter()
            .zip(&bodies)
            .position(|(h, b)| !body_matches(h, b))
        {
            return self.ban(
                peer,
                &format!("body {} of its branch does not match its header", at + i),
            );
        }
        got.extend(bodies);
        got.truncate(headers.len());
        // one budget for the bodies of every branch held, not one per peer: fork searches do not
        // hold the header poll, so every peer can be fetching a branch at once (this one's inflight
        // is already taken out). The budget is first come: a peer that holds most of it and stalls
        // delays other peers' branches until REQUEST_TIMEOUT releases its inflight and bans it.
        let held: usize = self
            .inflights
            .values()
            .filter_map(|i| match &i.stage {
                Stage::Branch(_, g) => Some(Self::body_bytes(g)),
                _ => None,
            })
            .sum();
        if held + Self::body_bytes(&got) > BRANCH_BYTES {
            return self.set_aside(peer, "a branch over the byte cap", NOT_YET);
        }
        if self.gate.stopped() {
            return;
        }
        // a peer may answer part of a request (a count or a byte limit): a branch deeper than one answer is
        // joined over several requests while each answer adds bodies; a part that does not reach above our head
        // is not a fault
        let reached = got
            .len()
            .checked_sub(1)
            .is_some_and(|i| headers[i].number > self.core.head().0);
        if !reached {
            if fresh && got.len() < headers.len() {
                return self.ask_branch(peer, headers, got);
            }
            return self.set_aside(peer, "answered part of a branch", NOT_YET);
        }
        // a header batch of another peer (polled while this search was open) imports on our chain: a switch
        // now would fail its blocks and blame their senders. The peer is only rested; a later poll searches again
        if self.batch.is_some() {
            return self.rest(peer);
        }
        headers.truncate(got.len());
        // the branch of another peer, adopted since this one was cut, may have unwound the block it starts on:
        // the peer is only rested. Blocks it made ours are skipped at adopt
        let stale = {
            let h = self.core.hist.read();
            headers
                .iter()
                .find(|x| h.hash_at(x.number) != Some(x.hash()))
                .is_none_or(|x| {
                    x.number
                        .checked_sub(1)
                        .is_none_or(|n| h.hash_at(n) != Some(x.parent_hash))
                })
        };
        if stale {
            return self.rest(peer);
        }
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
            .zip(got)
            .map(|(h, b)| (h, to_body(b).0))
            .collect();
        let core = self.core.clone();
        let t0 = Instant::now();
        let r = tokio::task::spawn_blocking(move || core.adopt(blocks, now()))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r.map_err(|e| e.to_string()));
        self.extend_deadlines(t0);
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
            if self.ask_bodies(peer) {
                left -= 1;
            } else if self.batch.as_ref().is_none_or(|b| !b.has_run()) {
                break;
            }
        }
    }

    /// Asks `peer` for the next unfilled, unreserved run of the batch; `false` when nothing was sent.
    fn ask_bodies(&mut self, peer: PeerId) -> bool {
        let n = self.cap(&peer).body_count(usize::MAX);
        let Some((start, headers)) = self.batch.as_mut().and_then(|b| b.take_run(peer, n)) else {
            return false;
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
            return true;
        }
        if let Some(b) = self.batch.as_mut() {
            b.release(&peer);
        }
        false
    }

    /// Import every contiguous filled prefix; a late range cannot jump ahead of a hole.
    async fn import_ready(&mut self, peer: PeerId) {
        let at = (self.clock)();
        let Some(batch) = self.batch.as_mut() else {
            return;
        };
        let (number, _) = self.core.head();
        while batch.next < batch.headers.len() && batch.headers[batch.next].number <= number {
            batch.next += 1;
        }
        let mut blocks = Vec::new();
        let mut senders = Vec::new();
        // blocks dated ahead of our clock, to park if the import stops on one of them
        let mut early = Vec::new();
        while batch.next < batch.headers.len() {
            let Some(b) = batch.got[batch.next].take() else {
                break;
            };
            let h = batch.headers[batch.next].clone();
            let from = batch.from[batch.next].unwrap_or(peer);
            senders.push((h.number, from));
            batch.next += 1;
            let body = to_body(b).0;
            if h.timestamp > at {
                early.push((h.clone(), body.clone(), from));
            }
            blocks.push((h, body));
        }
        let last = batch.headers.last().map(Header::hash);
        let done = batch.done();
        if done {
            self.batch = None;
        }
        if !blocks.is_empty() {
            if let Err(e) = self.import(blocks).await {
                if e.1 {
                    self.park_early(early);
                }
                // the sender of the first block above the head is the one whose body failed
                let (head, _) = self.core.head();
                let culprit = senders
                    .iter()
                    .find(|(n, _)| *n > head)
                    .map_or(peer, |(_, p)| *p);
                self.blame(culprit, &e.0, e.1);
                self.batch = None;
                self.publish_mark();
                return;
            }
        }
        if done {
            // after the import, so the head has passed the batch before `proven` lets go of it
            self.publish_mark();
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
        let at = (self.clock)();
        let t0 = Instant::now();
        let s0 = xone_sync::timing::get();
        let pool = self.pool.clone();
        let r = tokio::task::spawn_blocking(move || {
            // gossiped frame transactions wait while the import runs
            let _importing = pool.block_import_guard();
            let now = at;
            let mut kept = Vec::new();
            for (h, b) in blocks {
                if !may_import(&gate, &core, stop_at, &halt, &h) {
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
        self.extend_deadlines(t0);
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
        // no request asks more than this: a longer run is not an answer to ours
        if headers.len() as u64 > MAX_HEADERS_SERVE {
            return self.ban(peer, "answered more headers than asked");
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
                // block for its branch; an answer that is all ours is the "not yet" case: the peer is only rested
                // (polled after the others, `best()`), it keeps its claims, its deferred wants and its body work
                let floor = self.fork_floor(number);
                if origin == head && floor < number {
                    return self.ask(peer, Origin::Number(floor), Stage::Fork(Vec::new()));
                }
                return self.set_aside(peer, "does not know our head yet", NOT_YET);
            }
            Some(h) if h != origin => return self.ban(peer, "answered from another block"),
            _ => {}
        }
        // a by-hash ask (a block a vote named) answered from a block off our chain: what follows it does
        // not extend ours, and the peer answered what we asked
        if origin != head && self.core.hist.read().number_of(origin).is_none() {
            return;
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
                    self.ask(peer, Origin::Number(floor), Stage::Fork(Vec::new()));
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
        self.batch = Some(BodyBatch::new(rest.to_vec(), peer));
        self.mark_linked(peer, rest[rest.len() - 1].number);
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
                    // the headers are not executed yet: a peer that does not hold their bodies may only be
                    // behind (pruned, anchored); the peer that sent them is at fault on its own empty answer.
                    // Once every peer asked has none, the supplier is judged on its own answer: while it
                    // serves a range it is waited for, an idle supplier is asked, and a supplier that is gone,
                    // set aside (it timed out) or cannot be asked loses the batch
                    let mut forged = None;
                    let mut judge = None;
                    if let Some(b) = self.batch.as_mut() {
                        b.release(&peer);
                        b.empty += 1;
                        if peer == b.supplier {
                            forged = Some(peer);
                        } else if b.empty >= MAX_BODY_PEERS && b.reserved_of(&b.supplier).is_none()
                        {
                            judge = Some(b.supplier);
                        }
                    }
                    if forged != Some(peer) {
                        self.set_aside(peer, "does not hold the batch bodies", NOT_YET);
                    }
                    if let Some(s) = judge {
                        let gone = !self.known.contains_key(&s)
                            || self.banned.get(&s).is_some_and(|t| *t > Instant::now());
                        if gone || (!self.inflights.contains_key(&s) && !self.ask_bodies(s)) {
                            forged = Some(s);
                        }
                    }
                    if let Some(s) = forged {
                        self.batch = None;
                        self.ban(s, "no peer holds the bodies of its headers");
                    }
                    self.kick();
                    return;
                }
                let mut bad = None;
                if let Some(b) = self.batch.as_mut() {
                    let end = b.reserved_of(&peer).map_or(start, |(_, e)| e);
                    b.release(&peer);
                    b.empty = 0;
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
                stage: Stage::Branch(h, got),
                sent,
                ..
            }) => {
                self.record_ok(peer, Self::body_bytes(&bodies), sent);
                self.on_branch_bodies(peer, h, got, bodies).await;
            }
            Some(Inflight {
                stage: Stage::Sibling(h),
                sent,
                ..
            }) => {
                self.record_ok(peer, Self::body_bytes(&bodies), sent);
                if !self.may_import(&h) {
                    return;
                }
                if let Some(b) = bodies.into_iter().next() {
                    let core = self.core.clone();
                    let body = to_body(b).0;
                    let (n, hash) = (h.number, h.hash());
                    let t0 = Instant::now();
                    let r = tokio::task::spawn_blocking(move || core.import(*h, body, now())).await;
                    self.extend_deadlines(t0);
                    match r {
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

    /// One debug event (off by default) for every announcement or delivery, with the peer and the clock.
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
        tracing::debug!(
            target: "chain",
            how,
            number,
            %hash,
            peer = %short(peer),
            mono_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "received"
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
        if self.is_aside(&peer) {
            return;
        }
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
            if !self.may_import(&h) {
                return;
            }
            let body = Body {
                transactions: nb.block.transactions.iter().map(from_wire).collect(),
                uncles: nb.block.uncles,
                withdrawals: nb
                    .block
                    .withdrawals
                    .map(|w| w.into_iter().map(|r| r.0).collect()),
            };
            let core = self.core.clone();
            let at = (self.clock)();
            let t0 = Instant::now();
            let r = tokio::task::spawn_blocking(move || core.import(h, body, at)).await;
            self.extend_deadlines(t0);
            if let Ok(Err(e)) = r {
                self.blame(peer, &e.to_string(), is_early(&e));
            }
            return;
        }
        if h.number <= number {
            return;
        }
        if h.parent_hash == head && h.number == number + 1 {
            let hash = h.hash();
            let relay = (!self.core.spec.ethereum_rules).then(|| xone_net::eth::Block {
                header: h.clone(),
                transactions: nb.block.transactions.clone(),
                uncles: nb.block.uncles.clone(),
                withdrawals: nb.block.withdrawals.clone(),
            });
            let body = Body {
                transactions: nb.block.transactions.iter().map(from_wire).collect(),
                uncles: nb.block.uncles,
                withdrawals: nb
                    .block
                    .withdrawals
                    .map(|w| w.into_iter().map(|r| r.0).collect()),
            };
            // a block dated ahead of our clock is kept for a retry when the import refuses it for that alone
            let spare = (h.timestamp > (self.clock)()).then(|| (h.clone(), body.clone(), peer));
            if let Err(e) = self.import(vec![(h, body)]).await {
                if let Some(s) = spare.filter(|_| e.1) {
                    self.park_early(vec![s]);
                }
                self.blame(peer, &e.0, e.1);
                return;
            }
            // canonical `BroadcastBlock(block, true)` (`eth/fetcher/block_fetcher.go`, `eth/handler.go`): a
            // block that extends the head goes on whole to every peer that has not shown it
            if let Some(block) = relay.filter(|_| self.core.head().1 == hash) {
                let td = self.core.hist.read().td;
                let msg = Message::NewBlock(Box::new(xone_net::eth::NewBlock { block, td }));
                for p in relay_targets(&self.known, &peer, hash) {
                    let _ = self.peers.send(&p, msg.clone());
                }
            }
            return;
        }
        self.progress.confirmed.store(false, Ordering::Relaxed);
        self.kick();
    }

    /// Send the PQ gossip answers, disconnect peers that served a bad epoch proof, and cancel any
    /// local epoch-prover job whose epoch was accepted from a peer (v0.5 section 5.9).
    #[cfg(feature = "pq-devnet")]
    fn pq_apply(&mut self, actions: super::pq_gossip::PqActions) {
        if let Some(epoch) = actions.accepted_proof_epoch {
            if let Some(proof) = self.pq.as_ref().and_then(|pq| pq.pooled_proof(epoch)) {
                cache_pq_epoch_proof(&self.core, &proof);
            }
            if let Some(prover) = self.epoch_prover.as_ref() {
                if prover.on_peer_proof_accepted(epoch) {
                    tracing::debug!(
                        target: "pq_epoch_prover",
                        epoch,
                        "cancelled local epoch proof job after accepting peer proof"
                    );
                }
            }
        }
        for (peer, code, body) in actions.send {
            let msg = Message::Opaque {
                code,
                item: xone_net::eth::Raw(body.into()),
            };
            let _ = self.peers.send(&peer, msg);
        }
        for peer in actions.disconnect {
            self.peers
                .disconnect(&peer, DisconnectReason::SubprotocolError);
        }
    }

    /// Advance PQ gossip to the current head, record committed epoch roots for `0xe6..=0xe8`,
    /// and publish any newly completed Option B epoch proofs over `0xe6`.
    #[cfg(feature = "pq-devnet")]
    fn pq_advance_head(&mut self) {
        let head = self.core.head().0;
        let completed_epoch = match self.pq.as_mut() {
            Some(pq) => pq.on_head(head),
            None => return,
        };
        if let Some(epoch) = completed_epoch {
            self.pq_record_completed_epoch(epoch);
        }
        let unannounced = match self.epoch_prover.as_ref() {
            Some(prover) => prover.take_unannounced(),
            None => Vec::new(),
        };
        for done in unannounced {
            let wire = {
                let Some(pq) = self.pq.as_ref() else {
                    break;
                };
                super::pq_gossip::envelope_to_wire_proof(
                    &done.envelope,
                    done.last_block_hash,
                    done.headers_root,
                    pq.epoch_view().circuit_version,
                )
            };
            cache_pq_epoch_proof(&self.core, &wire);
            if let Some(pq) = self.pq.as_mut() {
                let actions = pq.publish_local_proof(wire);
                tracing::info!(
                    target: "pq_epoch_prover",
                    epoch = done.envelope.epoch,
                    bytes = done.envelope.proof_bytes.len(),
                    peers = actions.send.len(),
                    "announced local Option B epoch proof over 0xe6"
                );
                self.pq_apply(actions);
            }
        }
    }

    /// Compute `(last_block_hash, headers_root, pq_keys_root, min_quorum)` for a completed epoch
    /// and record it in `NodeEpochView` so `0xe6..=0xe8` relay checks 2..=4 can accept proofs.
    #[cfg(feature = "pq-devnet")]
    fn pq_record_completed_epoch(&mut self, epoch: u64) {
        use xone_consensus::v2::pq_epoch_prover::{compute_headers_root, supermajority_quorum};
        use xone_consensus::v2::pq_registry_a1::{
            mapping_u64_slot, PQ_REGISTRY_A1_ADDRESS, SLOT_PQ_KEYS_ROOT,
        };
        use xone_state::StateRead;

        let Some(epoch_len) = self.pq.as_ref().map(|pq| pq.epoch_len()) else {
            return;
        };
        let start = epoch.saturating_mul(epoch_len);
        let end = start.saturating_add(epoch_len).saturating_sub(1);
        let reader = self.core.chain.reader();
        let Some(last_block_hash) = reader.canonical_hash(end) else {
            return;
        };
        let mut hashes = Vec::with_capacity(usize::try_from(epoch_len).unwrap_or(900));
        for n in start..=end {
            let Some(h) = reader.canonical_hash(n) else {
                return;
            };
            hashes.push(h);
        }
        let headers_root = compute_headers_root(&hashes);
        let pq_keys_root = self
            .core
            .owned_state(last_block_hash)
            .map(|st| {
                let slot = mapping_u64_slot(epoch, SLOT_PQ_KEYS_ROOT);
                B256::from(st.storage(PQ_REGISTRY_A1_ADDRESS, slot).to_be_bytes::<32>())
            })
            .unwrap_or(B256::ZERO);
        if pq_keys_root.is_zero() {
            return;
        }
        let roster_size = reader
            .header(last_block_hash)
            .map(|h| h.validators.len() / 20)
            .filter(|&n| n > 0)
            .unwrap_or(4);
        let min_quorum = supermajority_quorum(roster_size);
        let roots = super::pq_gossip::EpochRoots {
            last_block_hash,
            headers_root,
            pq_keys_root,
            min_quorum,
        };
        if let Some(pq) = self.pq.as_mut() {
            if pq.record_committed_epoch(epoch, roots) {
                tracing::debug!(
                    target: "pq_epoch_prover",
                    epoch,
                    %last_block_hash,
                    %headers_root,
                    %pq_keys_root,
                    min_quorum,
                    "recorded committed PQ epoch roots for 0xe6..=0xe8"
                );
            }
        }
        if let Some(signer) = self.epoch_attestation_signer.clone() {
            if !self.epoch_attested.contains(&epoch) {
                self.pq_originate_epoch_attestation(
                    epoch,
                    epoch_len,
                    last_block_hash,
                    headers_root,
                    pq_keys_root,
                    &hashes,
                    &signer,
                );
            }
        }
        self.pq_try_enqueue_epoch_proof(epoch);
    }

    #[cfg(feature = "pq-devnet")]
    fn pq_active_leaves(
        &self,
        epoch: u64,
        last_block_hash: B256,
    ) -> Vec<xone_consensus::v2::pq_keys_root::ActiveKeyLeaf> {
        use xone_consensus::v2::pq_keys_root::ActiveKeyLeaf;
        use xone_consensus::v2::pq_registry_a1::{read_candidate_record, PQ_REGISTRY_A1_ADDRESS};
        use xone_state::StateRead;

        let Some(st) = self.core.owned_state(last_block_hash) else {
            return Vec::new();
        };
        let mut leaves = Vec::new();
        for candidate in xone_state::system_contracts::validator_0x88::candidates(&st) {
            let record =
                read_candidate_record(candidate, |s| st.storage(PQ_REGISTRY_A1_ADDRESS, s));
            if let Some(k) = record.effective_at(epoch) {
                leaves.push(ActiveKeyLeaf {
                    candidate,
                    scheme_id: k.scheme_id,
                    active_pk: k.public_key.to_vec(),
                });
            }
        }
        leaves.sort_by_key(|l| l.candidate);
        leaves
    }

    #[cfg(feature = "pq-devnet")]
    #[allow(clippy::too_many_arguments)]
    fn pq_originate_epoch_attestation(
        &mut self,
        epoch: u64,
        epoch_len: u64,
        last_block_hash: B256,
        headers_root: B256,
        pq_keys_root: B256,
        hashes: &[B256],
        signer: &EpochAttestationSigner,
    ) {
        use xone_consensus::v2::pq_epoch_prover::{
            compute_epoch_sidecar_commitment, encode_epoch_attestation_sidecar,
            epoch_attestation_digest,
        };
        use xone_net::pq_sidecar::SidecarChunk;

        let leaves = self.pq_active_leaves(epoch, last_block_hash);
        let Some((seat_idx, leaf)) = leaves
            .iter()
            .enumerate()
            .find(|(_, l)| l.candidate == signer.candidate())
        else {
            return;
        };
        let quorum_cert_count = u32::try_from(epoch_len).unwrap_or(60).max(1);
        let sidecar_commitment =
            compute_epoch_sidecar_commitment(epoch, last_block_hash, headers_root);
        let digest = epoch_attestation_digest(
            epoch,
            last_block_hash,
            headers_root,
            pq_keys_root,
            B256::ZERO,
            sidecar_commitment,
            quorum_cert_count,
        );
        let Some(signature) = signer.sign_for_leaf(leaf, digest) else {
            return;
        };
        let payload =
            encode_epoch_attestation_sidecar(epoch, leaf.candidate, leaf.scheme_id, &signature);
        let block_hash = hashes
            .get(seat_idx % hashes.len().max(1))
            .copied()
            .unwrap_or(last_block_hash);
        let chunk = SidecarChunk {
            epoch,
            block_hash,
            scheme_id: leaf.scheme_id,
            chunk_index: 0,
            chunk_count: 1,
            payload: payload.into(),
        };
        if let Some(pq) = self.pq.as_mut() {
            match pq.originate_sidecar(&chunk) {
                Ok(actions) => {
                    self.epoch_attested.insert(epoch);
                    while self.epoch_attested.len() > 64 {
                        if let Some(&oldest) = self.epoch_attested.first() {
                            self.epoch_attested.remove(&oldest);
                        } else {
                            break;
                        }
                    }
                    tracing::info!(
                        target: "pq_epoch_prover",
                        epoch,
                        candidate = %leaf.candidate,
                        peers = actions.send.len(),
                        "originated Option B PQ epoch attestation over 0xe5"
                    );
                    self.pq_apply(actions);
                }
                Err(e) => {
                    tracing::debug!(
                        target: "pq_epoch_prover",
                        epoch,
                        error = %e,
                        "failed to originate Option B PQ epoch attestation sidecar"
                    );
                }
            }
        }
    }

    #[cfg(feature = "pq-devnet")]
    fn pq_ingest_attestation_sidecar(&mut self, raw_body: &[u8]) {
        use xone_consensus::v2::pq_epoch_prover::decode_epoch_attestation_sidecar;
        use xone_net::pq_sidecar::SidecarChunk;

        let Ok(chunk) = SidecarChunk::decode(raw_body) else {
            return;
        };
        let Some((att_epoch, candidate, scheme_id, signature)) =
            decode_epoch_attestation_sidecar(chunk.payload.as_ref())
        else {
            return;
        };
        if att_epoch != chunk.epoch || scheme_id != chunk.scheme_id {
            return;
        }
        self.epoch_attestations
            .entry(att_epoch)
            .or_default()
            .insert(candidate, (scheme_id, signature));
        while self.epoch_attestations.len() > 16 {
            if let Some(&oldest) = self.epoch_attestations.keys().next() {
                self.epoch_attestations.remove(&oldest);
            } else {
                break;
            }
        }
        self.pq_try_enqueue_epoch_proof(att_epoch);
    }

    #[cfg(feature = "pq-devnet")]
    fn pq_try_enqueue_epoch_proof(&mut self, epoch: u64) {
        use xone_consensus::v2::pq_epoch_prover::{
            compute_epoch_sidecar_commitment, epoch_attestation_digest, EpochProofInput,
            EpochQuorumAttestation,
        };
        use xone_consensus::v2::pq_keys_root::{pq_keys_root as compute_root, prove_inclusion};

        let Some(prover) = self.epoch_prover.as_ref() else {
            return;
        };
        if self.epoch_proved_or_queued.contains(&epoch) {
            return;
        }
        let Some((roots, epoch_len)) = self
            .pq
            .as_ref()
            .and_then(|pq| pq.epoch_view().get(epoch).map(|r| (r, pq.epoch_len())))
        else {
            return;
        };
        let Some(raw_atts) = self.epoch_attestations.get(&epoch) else {
            return;
        };
        if raw_atts.len() < usize::from(roots.min_quorum) {
            return;
        }
        let leaves = self.pq_active_leaves(epoch, roots.last_block_hash);
        if compute_root(&leaves).ok() != Some(roots.pq_keys_root) {
            return;
        }
        let quorum_cert_count = u32::try_from(epoch_len).unwrap_or(60).max(1);
        let sidecar_commitment =
            compute_epoch_sidecar_commitment(epoch, roots.last_block_hash, roots.headers_root);
        let digest = epoch_attestation_digest(
            epoch,
            roots.last_block_hash,
            roots.headers_root,
            roots.pq_keys_root,
            B256::ZERO,
            sidecar_commitment,
            quorum_cert_count,
        );
        let mut verified = Vec::with_capacity(raw_atts.len());
        for (&candidate, (scheme_id, sig)) in raw_atts {
            let Some(leaf) = leaves
                .iter()
                .find(|l| l.candidate == candidate && l.scheme_id == *scheme_id)
            else {
                continue;
            };
            if !xone_evm::precompiles::pq_devnet_verify(
                leaf.scheme_id,
                &leaf.active_pk,
                digest.as_slice(),
                sig,
            ) {
                continue;
            }
            let Ok((_, key_proof)) = prove_inclusion(&leaves, candidate) else {
                continue;
            };
            verified.push(EpochQuorumAttestation {
                leaf: leaf.clone(),
                key_proof,
                signature: sig.clone(),
            });
        }
        if verified.len() < usize::from(roots.min_quorum) {
            return;
        }
        let input = EpochProofInput {
            epoch,
            last_block_hash: roots.last_block_hash,
            headers_root: roots.headers_root,
            pq_keys_root: roots.pq_keys_root,
            prev_epoch_proof_hash: B256::ZERO,
            sidecar_commitment,
            quorum_cert_count,
            quorum_threshold: roots.min_quorum,
            attestations: verified,
        };
        let att_count = input.attestations.len();
        match prover.enqueue(input) {
            Ok(()) => {
                self.epoch_proved_or_queued.insert(epoch);
                while self.epoch_proved_or_queued.len() > 64 {
                    if let Some(&oldest) = self.epoch_proved_or_queued.first() {
                        self.epoch_proved_or_queued.remove(&oldest);
                    } else {
                        break;
                    }
                }
                tracing::info!(
                    target: "pq_epoch_prover",
                    epoch,
                    attestations = att_count,
                    min_quorum = roots.min_quorum,
                    "queued live Option B epoch proof job"
                );
            }
            Err(e) => {
                tracing::debug!(
                    target: "pq_epoch_prover",
                    epoch,
                    error = %e,
                    "skipped Option B epoch proof enqueue"
                );
            }
        }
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
                tracing::debug!(
                    target: "chain",
                    %head,
                    rank,
                    peer = %short(&peer),
                    mono_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "received Status"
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
                #[cfg(feature = "pq-devnet")]
                if let Some(pq) = self.pq.as_mut() {
                    pq.on_connected(peer, version);
                }
                // geth `syncTransactions`: the new peer is sent the pending pool
                self.pool.sync_new_peer(&peer, version);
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
                #[cfg(feature = "pq-devnet")]
                if let Some(pq) = self.pq.as_mut() {
                    let actions = pq.on_disconnected(&peer);
                    self.pq_apply(actions);
                }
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
            Event::Message { peer, msg, .. } => match msg {
                #[cfg(feature = "pq-devnet")]
                Message::Opaque { code, ref item }
                    if xone_net::eth::codes::PQ_WIRE_RESERVED.contains(&code) =>
                {
                    self.pq_advance_head();
                    if let Some(pq) = self.pq.as_mut() {
                        let reader = self.core.chain.reader();
                        if let Some(actions) =
                            pq.on_message_with(&peer, code, &item.0, |h| reader.header(h).is_some())
                        {
                            self.pq_apply(actions);
                        }
                    }
                    if code == xone_net::pq_sidecar::SIDECAR_CODE {
                        self.pq_ingest_attestation_sidecar(&item.0);
                    }
                }
                Message::BlockHeaders { id, headers } if self.matches(&peer, id) => {
                    match self.inflights.get(&peer).map(|i| &i.stage) {
                        Some(Stage::Headers(origin)) => {
                            let origin = *origin;
                            self.on_headers(peer, origin, headers).await;
                        }
                        Some(Stage::Fork(_)) => self.on_fork_headers(peer, headers),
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
                    if let Some(asked) = self.tx_reqs.answer_cells(&peer, id, mask, Instant::now())
                    {
                        self.on_cells(peer, &hashes, &cells, mask, &asked);
                    } else {
                        tracing::debug!(target: "chain", "unsolicited Cells from {} dropped", short(&peer));
                    }
                }
                // geth `Bfter.Vote`/`Timeout`/`SyncInfo` (`eth/bft/handler.go:187-229`): a validator verifies
                // and handles every BFT message of its peers. On an XDPoS V2 chain every node gets them: a node
                // without `--mine` verifies and relays them (`producer::Relay`).
                Message::Bft(m) => {
                    #[cfg(feature = "pq-devnet")]
                    if let Some(pq) = self.pq.as_mut() {
                        pq.on_full_vote(&m.encode_body());
                    }
                    if let Some(tx) = &self.bft {
                        let head = self.core.head().0;
                        if bft_far_ahead(&m, head, self.core.spec.xdpos.epoch) {
                            self.bft_ahead += 1;
                            if self.bft_ahead.is_power_of_two() {
                                tracing::debug!(target: "chain", "BFT message for block {} past head {head} dropped before the queue; {} so far", bft_needs(&m), self.bft_ahead);
                            }
                        } else if self.bft_rate.allow(peer, Instant::now()) {
                            forward_bft(tx, peer, m, head, &mut self.bft_dropped);
                        }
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
                    #[cfg(feature = "pq-devnet")]
                    {
                        self.pq_advance_head();
                        if let Some(pq) = self.pq.as_mut() {
                            let actions = pq.on_tick();
                            self.pq_apply(actions);
                        }
                    }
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
                    self.banned.retain(|_, t| *t > now);
                    self.custody_tick(now);
                    let fallback = self.avail.expire(now.into_std());
                    self.send_cell_fetches(fallback);
                    self.import_parked().await;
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
    bft: Option<BftIntake>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    gate: crate::diskguard::ImportGate,
    stop_at: Option<B256>,
    halt: Arc<crate::syncstop::Halt>,
    ingress: crate::config::TxIngress,
    /// `--p2p.maxupload`.
    budget: Option<Arc<super::upload_budget::UploadBudget>>,
    /// `--net.serve-cells` / `--net.eth73`.
    serve_cells: bool,
    /// Shared with the producer: votes for a missing block.
    wants: BlockWants,
    /// Option B off-critical-path epoch prover daemon (non-masternode full nodes only).
    #[cfg(feature = "pq-devnet")]
    epoch_prover: Option<Arc<super::pq_epoch_prover::EpochProverDaemon>>,
    /// Validator-side PQ epoch attestation signer (`--mine.pq-key` on validator nodes only).
    #[cfg(feature = "pq-devnet")]
    epoch_attestation_signer: Option<Arc<EpochAttestationSigner>>,
    /// The follower, the event pump and the data server are critical workers.
    supervisor: crate::lifecycle::Supervisor,
}

impl ChainService {
    pub fn with_supervisor(mut self, s: crate::lifecycle::Supervisor) -> Self {
        self.supervisor = s;
        self
    }

    #[cfg(feature = "pq-devnet")]
    pub fn with_epoch_prover(
        mut self,
        prover: Option<Arc<super::pq_epoch_prover::EpochProverDaemon>>,
    ) -> Self {
        self.epoch_prover = prover;
        self
    }

    #[cfg(feature = "pq-devnet")]
    pub fn with_epoch_attestation_signer(
        mut self,
        signer: Option<Arc<EpochAttestationSigner>>,
    ) -> Self {
        self.epoch_attestation_signer = signer;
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

    /// `--net.serve-cells` / `--net.eth73`: answer inbound `GetCells` from the held cells.
    pub fn with_serve_cells(mut self, on: bool) -> Self {
        self.serve_cells = on;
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
        bft: Option<BftIntake>,
    ) -> Self {
        let progress = Arc::new(Progress::default());
        let (n, _) = core.head();
        progress.start.store(n, Ordering::Relaxed);
        progress.highest.store(n, Ordering::Relaxed);
        progress.proven.store(n, Ordering::Relaxed);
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
            serve_cells: false,
            wants: BlockWants::default(),
            #[cfg(feature = "pq-devnet")]
            epoch_prover: None,
            #[cfg(feature = "pq-devnet")]
            epoch_attestation_signer: None,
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
            rested: HashMap::new(),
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
            #[cfg(feature = "pq-devnet")]
            pq: pq_gossip_for(&self.core.spec),
            #[cfg(feature = "pq-devnet")]
            epoch_prover: self.epoch_prover.clone(),
            #[cfg(feature = "pq-devnet")]
            epoch_attestation_signer: self.epoch_attestation_signer.clone(),
            #[cfg(feature = "pq-devnet")]
            epoch_attestations: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            epoch_attested: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            epoch_proved_or_queued: std::collections::BTreeSet::new(),
            gate: self.gate.clone(),
            stop_at: self.stop_at,
            halt: self.halt.clone(),
            txs: TxIntake::default(),
            ingress: self.ingress,
            wants: self.wants.clone(),
            mark: Mark {
                verified: self.progress.proven.load(Ordering::Relaxed),
                claims: HashMap::new(),
                corroborated_claims: HashMap::new(),
                linked: HashMap::new(),
            },
            bft_dropped: 0,
            bft_ahead: 0,
            bft_rate: BftRate::default(),
            deferred: Vec::new(),
            future: FutureQueue::default(),
            clock: now,
        };
        // Data requests are answered by a task of their own; the follower gets the rest.
        let mut server = Server {
            core: self.core.clone(),
            peers: self.net.peers.clone(),
            pool: self.pool.clone(),
            serving: Arc::new(Semaphore::new(SERVING)),
            jobs: ServeJobs::new(SERVING + SERVE_QUEUE),
            budget: self.budget.clone(),
            serve_cells: self.serve_cells,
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
                    Event::Message { peer, msg, .. } if for_server(&msg) => {
                        server.serve(&peer, &msg)
                    }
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

/// The per-transaction cell lists of a `Cells` reply, which is one RLP list of lists. The outer items are
/// counted before anything is allocated: a 10 MiB list of empty lists decodes to about
/// 26 bytes of memory per wire byte, so a count other than `want` is refused unread. Each cell must be a
/// string of [`CELL_BYTES`]: an inner list of empty strings would decode to 32 bytes per wire byte.
///
/// `pub` and hidden only so `tests/cells_alloc.rs` can count the bytes a refusal allocates.
#[doc(hidden)]
pub fn decode_cells(cells: &Raw, want: usize) -> Result<Vec<Vec<Bytes>>, &'static str> {
    const MALFORMED: &str = "malformed cells";
    let mut buf = &cells.0[..];
    let outer = alloy_rlp::Header::decode(&mut buf).map_err(|_| MALFORMED)?;
    if !outer.list {
        return Err(MALFORMED);
    }
    let mut items = buf.get(..outer.payload_length).ok_or(MALFORMED)?;
    let mut n = 0usize;
    while !items.is_empty() {
        let h = alloy_rlp::Header::decode(&mut items).map_err(|_| MALFORMED)?;
        if !h.list {
            return Err(MALFORMED);
        }
        let mut tx_cells = items.get(..h.payload_length).ok_or(MALFORMED)?;
        items = &items[h.payload_length..];
        while !tx_cells.is_empty() {
            let c = alloy_rlp::Header::decode(&mut tx_cells).map_err(|_| MALFORMED)?;
            if c.list || c.payload_length != CELL_BYTES {
                return Err("cell of the wrong size");
            }
            tx_cells = tx_cells.get(c.payload_length..).ok_or(MALFORMED)?;
        }
        n += 1;
        if n > want {
            return Err("cells reply length mismatch");
        }
    }
    if n != want {
        return Err("cells reply length mismatch");
    }
    alloy_rlp::Decodable::decode(&mut &cells.0[..]).map_err(|_| MALFORMED)
}

/// The peers a received block `hash` from `from` is relayed to: every other peer whose last
/// announcement is not that block, on a version that carries `NewBlock` (eth/69 to eth/72 dropped it).
fn relay_targets(known: &HashMap<PeerId, Peer>, from: &PeerId, hash: B256) -> Vec<PeerId> {
    known
        .iter()
        .filter(|(id, p)| *id != from && p.head != hash && !(69..100).contains(&p.version))
        .map(|(id, _)| *id)
        .collect()
}

/// See [`Follower::may_import`]; also called from the blocking import task.
fn may_import(
    gate: &crate::diskguard::ImportGate,
    core: &Core,
    stop_at: Option<B256>,
    halt: &crate::syncstop::Halt,
    h: &Header,
) -> bool {
    !gate.stopped()
        && !crate::syncstop::reached(core, stop_at)
        && halt.allows(h.number, h.timestamp)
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

    /// Headers carrying a 108-signer hybrid ML-DSA-65 QC (the PQ devnet row) are served
    /// under the byte budget, so a full 192-header request is answered within `MAX_MESSAGE`; the
    /// 192-header count cap itself is unchanged.
    #[test]
    fn hybrid_qc_headers_answer_stays_under_max_message() {
        use xone_primitives::pq_limits::{limits, HYBRID_MLDSA65, OVERHEADS};
        let l = limits(HYBRID_MLDSA65, 108, OVERHEADS);
        let h = |n: u64| {
            Some(Header {
                number: n,
                extra_data: vec![2; l.v2_extra].into(),
                ..Header::default()
            })
        };
        let out = headers_answer(Some(0), MAX_HEADERS_SERVE, 1, false, h);
        let bytes: usize = out.iter().map(alloy_rlp::Encodable::length).sum();
        assert!(!out.is_empty() && (out.len() as u64) < MAX_HEADERS_SERVE);
        assert!(bytes + OVERHEADS.response <= xone_net::eth::codes::MAX_MESSAGE);
        assert_eq!(MAX_HEADERS_SERVE, 192);
    }

    /// one peer hands the producer at most `BFT_PER_PEER_SEC` messages a second, so it
    /// cannot fill the shared channel alone; another peer and the next second are not held back.
    #[test]
    fn one_peer_has_a_bounded_bft_rate() {
        let mut r = BftRate::default();
        let t0 = Instant::now();
        for _ in 0..BFT_PER_PEER_SEC {
            assert!(r.allow(pid(1), t0));
        }
        assert!(!r.allow(pid(1), t0 + Duration::from_millis(900)));
        assert!(r.allow(pid(2), t0));
        assert!(r.allow(pid(1), t0 + Duration::from_secs(1)));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(32))]
        /// Any bursts of any peers: a peer never gets more than two windows
        /// of messages through in one second (a window edge can add a second window). If
        /// `allow` admits everything, a burst past two windows fails the bound.
        #[test]
        fn bft_admission_is_bounded_per_peer_whatever_the_others_send(
            bursts in proptest::collection::vec(
                (0u8..3, 0u64..400, 1u32..=3 * BFT_PER_PEER_SEC),
                1..8,
            ),
        ) {
            let mut r = BftRate::default();
            let t0 = Instant::now();
            let mut at = 0u64;
            let mut admitted: HashMap<u8, Vec<u64>> = HashMap::new();
            for (peer, gap, n) in bursts {
                at += gap;
                for _ in 0..n {
                    if r.allow(pid(peer), t0 + Duration::from_millis(at)) {
                        admitted.entry(peer).or_default().push(at);
                    }
                }
            }
            for times in admitted.values() {
                for (i, t) in times.iter().enumerate() {
                    let span = times[i..].iter().take_while(|u| **u < t + 1000).count();
                    proptest::prop_assert!(span <= 2 * BFT_PER_PEER_SEC as usize);
                }
            }
        }
    }

    fn timeout_msg(round: u64) -> BftMessage {
        BftMessage::Timeout(xone_primitives::Timeout {
            round,
            signature: Bytes::new(),
            gap_number: 0,
        })
    }

    fn round_of(m: &BftMessage) -> u64 {
        match m {
            BftMessage::Timeout(t) => t.round,
            _ => unreachable!("tests queue timeouts only"),
        }
    }

    #[test]
    fn the_bft_queue_is_bounded_and_counts_drops() {
        // the producer is not reading; ten times the bound is sent, by enough peers that none is at its share
        let q = BftIntake::unpumped(BFT_QUEUE, BFT_QUEUE);
        let mut dropped = 0;
        for _ in 0..10 * BFT_QUEUE {
            forward_bft(&q, pid(9), timeout_msg(1), 0, &mut dropped);
        }
        let g = q.shared.queue.lock().unwrap();
        assert_eq!(g.now.len, BFT_QUEUE);
        assert_eq!(dropped, 9 * BFT_QUEUE as u64);
        drop(g);
        // drained: it takes messages again
        let mut g = q.shared.queue.lock().unwrap();
        assert!(g.pop().is_some());
        drop(g);
        assert!(forward_bft(&q, pid(9), timeout_msg(1), 0, &mut dropped));
    }

    /// A vote or timeout whose gap block, or a SyncInfo whose QC block, lies more than two epochs past the
    /// head is dropped before the queue; up to the window, and anything behind the head, is queued.
    #[test]
    fn a_bft_message_far_past_the_head_is_dropped_before_the_queue() {
        use xone_primitives::{BlockInfo, QuorumCert, SyncInfo, TimeoutCert, Vote};
        let epoch = 900;
        let head = 10_000;
        let edge = head + BFT_AHEAD_EPOCHS * epoch;
        let timeout = |gap| {
            BftMessage::Timeout(xone_primitives::Timeout {
                round: 1,
                signature: Bytes::new(),
                gap_number: gap,
            })
        };
        let info = |number| BlockInfo {
            hash: B256::ZERO,
            round: 1,
            number,
        };
        let vote = |gap| {
            BftMessage::Vote(Vote {
                proposed_block_info: info(head),
                signature: Bytes::new(),
                gap_number: gap,
            })
        };
        let sync = |number| {
            BftMessage::SyncInfo(SyncInfo {
                highest_quorum_cert: QuorumCert {
                    proposed_block_info: info(number),
                    signatures: vec![],
                    gap_number: 0,
                },
                highest_timeout_cert: TimeoutCert {
                    round: 0,
                    signatures: vec![],
                    gap_number: 0,
                },
            })
        };
        for m in [
            timeout(0),
            timeout(head),
            timeout(edge),
            vote(edge),
            sync(edge),
        ] {
            assert!(!bft_far_ahead(&m, head, epoch), "{m:?}");
        }
        for m in [
            timeout(edge + 1),
            vote(edge + 1),
            sync(edge + 1),
            vote(u64::MAX),
        ] {
            assert!(bft_far_ahead(&m, head, epoch), "{m:?}");
        }
        // a vote's own block does not count, only its gap block
        let mut far_block = vote(head);
        if let BftMessage::Vote(v) = &mut far_block {
            v.proposed_block_info.number = u64::MAX;
        }
        assert!(!bft_far_ahead(&far_block, head, epoch));
        // a chain spec with epoch 0 still has a window of two blocks, and the head never overflows
        assert!(!bft_far_ahead(&timeout(head + 2), head, 0));
        assert!(bft_far_ahead(&timeout(head + 3), head, 0));
        assert!(!bft_far_ahead(&timeout(u64::MAX), u64::MAX, epoch));
    }

    /// only a message whose gap block (or QC block) lies past the head goes to the `ahead` lane
    #[test]
    fn only_a_message_that_needs_a_block_past_the_head_goes_to_the_ahead_lane() {
        let timeout = |gap| {
            BftMessage::Timeout(xone_primitives::Timeout {
                round: 1,
                signature: Bytes::new(),
                gap_number: gap,
            })
        };
        let head = 10_000;
        assert!(!bft_past_head(&timeout(0), head));
        assert!(!bft_past_head(&timeout(head), head));
        assert!(bft_past_head(&timeout(head + 1), head));
        assert!(bft_past_head(&timeout(u64::MAX), head));
    }

    /// the follower's hand-off picks the lane: a timeout whose gap block is the head goes to the main lane, one
    /// at head + 1 to the side lane, and the main lane is taken first
    #[test]
    fn forward_bft_puts_a_message_past_the_head_in_the_side_lane() {
        let head = 10_000;
        let timeout = |gap| {
            BftMessage::Timeout(xone_primitives::Timeout {
                round: gap,
                signature: Bytes::new(),
                gap_number: gap,
            })
        };
        let q = BftIntake::unpumped(BFT_QUEUE, BFT_PER_PEER_QUEUED);
        let mut dropped = 0;
        let (at, past) = (timeout(head), timeout(head + 1));
        assert!(forward_bft(&q, pid(1), past, head, &mut dropped));
        assert!(forward_bft(&q, pid(1), at, head, &mut dropped));
        let mut g = q.shared.queue.lock().unwrap();
        assert_eq!((g.now.len, g.ahead.len), (1, 1));
        assert_eq!(round_of(&g.pop().unwrap().1), head);
        assert_eq!(round_of(&g.pop().unwrap().1), head + 1);
        assert!(g.pop().is_none());
        assert_eq!(dropped, 0);
    }

    /// 8 peers flood messages that need a block past the head: they fill only the small `ahead` lane, each
    /// peer within its share there, and a message the node can judge, queued after them, is taken first
    #[test]
    fn messages_past_the_head_wait_in_a_small_lane_behind_the_ones_the_node_can_judge() {
        let mut q = Lanes::new(BFT_QUEUE, BFT_PER_PEER_QUEUED);
        for round in 0..BFT_AHEAD_QUEUE as u64 {
            for f in 1..=8u8 {
                q.push(pid(f), timeout_msg(1_000_000 + round), true);
            }
        }
        assert_eq!(q.ahead.len, BFT_AHEAD_QUEUE);
        assert_eq!(q.now.len, 0);
        for f in 1..=8u8 {
            assert!(q.ahead.queued(&pid(f)) <= BFT_AHEAD_PER_PEER);
        }
        // a flooder's own judgeable message and an honest vote still get in, and come out first
        assert_eq!(q.push(pid(1), timeout_msg(7), false), Pushed::Queued);
        assert_eq!(q.push(pid(100), timeout_msg(8), false), Pushed::Queued);
        let first: Vec<u64> = (0..2).map(|_| round_of(&q.pop().unwrap().1)).collect();
        assert_eq!(first, vec![7, 8]);
        // then the ahead lane drains
        assert_eq!(std::iter::from_fn(|| q.pop()).count(), BFT_AHEAD_QUEUE);
    }

    /// one peer never holds more than its share, however fast it sends
    #[test]
    fn one_peer_cannot_hold_more_than_its_share_of_the_bft_queue() {
        let mut q = FairQueue::new(BFT_QUEUE, BFT_PER_PEER_QUEUED);
        for _ in 0..3 * BFT_PER_PEER_QUEUED {
            q.push(pid(1), timeout_msg(9));
        }
        assert_eq!(q.queued(&pid(1)), BFT_PER_PEER_QUEUED);
        // the rest of the queue is still open to others
        assert_eq!(q.push(pid(2), timeout_msg(1)), Pushed::Queued);
    }

    /// 8 peers send junk until the queue is full, as in a junk flood (unjudgeable messages cost
    /// the same to queue as any other); an honest relay then sends its 108 votes of a round. All
    /// 108 get in, and the producer reaches all of them within one message of every junk peer each, not
    /// after the 4096 queued before them. Before the quota the queue was FIFO and the 108 were
    /// dropped at the full queue.
    #[test]
    fn flooding_peers_cannot_crowd_honest_bft_votes_out_of_the_queue() {
        let mut q = FairQueue::new(BFT_QUEUE, BFT_PER_PEER_QUEUED);
        let flooders: Vec<PeerId> = (1..=8).map(pid).collect();
        // 8 x 512 fills 4096; each flooder is under its own share, so only the queue bound stops it
        for round in 0..BFT_QUEUE / 8 {
            for f in &flooders {
                assert_eq!(
                    q.push(*f, timeout_msg(1_000_000 + round as u64)),
                    Pushed::Queued
                );
            }
        }
        assert_eq!(q.len, BFT_QUEUE);
        let honest = pid(100);
        for round in 0..108u64 {
            assert!(
                q.push(honest, timeout_msg(round)) == Pushed::Evicted,
                "vote {round} must get in by evicting a flooder's oldest"
            );
        }
        // the queue is still bounded, the honest relay holds its 108, the flooders gave them up
        assert_eq!(q.len, BFT_QUEUE);
        assert_eq!(q.queued(&honest), 108);
        let lost: usize = flooders.iter().map(|f| BFT_QUEUE / 8 - q.queued(f)).sum();
        assert_eq!(lost, 108);
        // taken in turn: all 108 honest votes, in order, within 9 x 108 messages
        let mut next_honest = 0u64;
        for _ in 0..9 * 108 {
            let (p, m) = q.pop().unwrap();
            if p == honest {
                assert_eq!(round_of(&m), next_honest);
                next_honest += 1;
            }
        }
        assert_eq!(next_honest, 108);
    }

    /// a flooder that is itself the heaviest peer cannot evict anyone, and cannot evict an honest peer
    /// that holds as much as it does
    #[test]
    fn eviction_takes_from_the_heaviest_peer_only() {
        let mut q = FairQueue::new(4, 4);
        assert_eq!(q.push(pid(1), timeout_msg(1)), Pushed::Queued);
        assert_eq!(q.push(pid(1), timeout_msg(2)), Pushed::Queued);
        assert_eq!(q.push(pid(2), timeout_msg(3)), Pushed::Queued);
        assert_eq!(q.push(pid(2), timeout_msg(4)), Pushed::Queued);
        // full, equal: the newcomer's peer is refused
        assert_eq!(q.push(pid(2), timeout_msg(5)), Pushed::Refused);
        assert_eq!(q.push(pid(1), timeout_msg(5)), Pushed::Refused);
        // a third peer holds nothing: it evicts the oldest of a heaviest peer
        assert_eq!(q.push(pid(3), timeout_msg(6)), Pushed::Evicted);
        assert_eq!(q.len, 4);
        assert_eq!(q.queued(&pid(1)) + q.queued(&pid(2)), 3);
        // a peer with one queued now evicts from the one with two, never from itself
        let heavy = if q.queued(&pid(1)) == 2 {
            pid(1)
        } else {
            pid(2)
        };
        assert_eq!(q.push(pid(3), timeout_msg(7)), Pushed::Evicted);
        assert_eq!(q.queued(&pid(3)), 2);
        assert_eq!(q.queued(&heavy), 1);
    }

    /// the producer takes one message per peer in turn, and each peer's own messages in order
    #[test]
    fn the_bft_queue_is_read_round_robin_and_first_in_first_out_per_peer() {
        let mut q = FairQueue::new(64, 64);
        for i in 0..3u64 {
            q.push(pid(1), timeout_msg(10 + i));
        }
        q.push(pid(2), timeout_msg(20));
        let got: Vec<(PeerId, u64)> = std::iter::from_fn(|| q.pop())
            .map(|(p, m)| (p, round_of(&m)))
            .collect();
        assert_eq!(
            got,
            vec![(pid(1), 10), (pid(2), 20), (pid(1), 11), (pid(1), 12)]
        );
        assert_eq!(q.len, 0);
        assert!(q.ring.is_empty() && q.queues.is_empty());
    }

    /// through the thread: a flood queued first and an honest vote after it, with a producer that reads
    /// slowly, reaches the producer's channel within one message per flooder
    #[test]
    fn the_intake_thread_hands_honest_votes_over_ahead_of_a_flood() {
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        let q = BftIntake::unpumped(BFT_QUEUE, BFT_PER_PEER_QUEUED);
        for round in 0..400u64 {
            for f in 1..=4u8 {
                assert!(q.offer(pid(f), timeout_msg(1_000 + round), false));
            }
        }
        assert!(q.offer(pid(100), timeout_msg(7), false));
        q.pump(tx);
        let mut taken = 0;
        loop {
            let (p, m) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
            taken += 1;
            if p == pid(100) {
                assert_eq!(round_of(&m), 7);
                break;
            }
        }
        // 4 flooders and one honest peer take turns: the honest vote is among the first 5
        assert!(taken <= 5, "honest vote came after {taken} messages");
        // dropping the intake stops the thread: the channel disconnects once it is drained
        drop(q);
        let end = std::time::Instant::now() + Duration::from_secs(10);
        while rx.recv_timeout(Duration::from_millis(200)).is_ok() {
            assert!(
                std::time::Instant::now() < end,
                "the intake thread did not stop"
            );
        }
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

    /// announced numbers are display only. One forged claim, or two that
    /// corroborate each other, raise `highestBlock` but never the producer's gate.
    #[test]
    fn announced_claims_never_raise_the_proven_number() {
        let mut m = Mark::default();
        m.verified(100);
        m.claim(pid(1), u64::MAX, 100);
        assert_eq!(m.value(), 100 + MAX_AHEAD);
        assert_eq!(m.proven(), 100);
        m.claim(pid(2), u64::MAX, 100);
        assert_eq!(m.value(), 100 + MAX_CORROBORATED_AHEAD);
        assert_eq!(m.proven(), 100);
    }

    /// a linked header run holds the producer's gate only while its sender stays; a forger that
    /// leaves or is set aside takes the number with it.
    #[test]
    fn a_linked_run_leaves_the_proven_number_with_its_peer() {
        let mut m = Mark::default();
        m.verified(100);
        m.linked(pid(1), 5_100);
        assert_eq!((m.proven(), m.value()), (5_100, 5_100));
        m.drop_claim(&pid(1));
        assert_eq!((m.proven(), m.value()), (100, 100));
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

    /// A legacy transaction wrapped in an RLP string is not the canonical wire form: geth refuses
    /// the body, so the body does not match its header here either.
    #[test]
    fn a_string_wrapped_legacy_transaction_does_not_match_the_header() {
        let legacy = Bytes::from(alloy_rlp::encode(vec![Bytes::from(vec![1u8; 3]); 9]));
        let header = Header {
            tx_root: alloy_trie::root::ordered_trie_root_encoded(std::slice::from_ref(&legacy)),
            uncle_hash: keccak256(alloy_rlp::encode(Vec::<Header>::new())),
            ..Header::default()
        };
        let body = |r: Raw| BlockBody {
            transactions: vec![r],
            uncles: vec![],
            withdrawals: None,
        };
        assert!(body_matches(&header, &body(Raw(legacy.clone()))));
        let wrapped = Raw(alloy_rlp::encode(&legacy).into());
        assert!(!body_matches(&header, &body(wrapped)));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(128))]
        /// For generated items: a legacy list is kept as is, a string around a list is never
        /// unwrapped (so its body root differs), and a string around a typed item is unwrapped.
        #[test]
        fn from_wire_unwraps_only_a_string_around_a_typed_item(
            fields in proptest::collection::vec(proptest::collection::vec(0u8.., 0..40), 1..12),
            ty in 0u8..0xc0,
            payload in proptest::collection::vec(0u8.., 1..80),
        ) {
            let legacy: Bytes = alloy_rlp::encode(
                fields.into_iter().map(Bytes::from).collect::<Vec<_>>()).into();
            proptest::prop_assert_eq!(from_wire(&Raw(legacy.clone())), legacy.clone());
            let wrapped: Bytes = alloy_rlp::encode(&legacy).into();
            proptest::prop_assert_eq!(from_wire(&Raw(wrapped.clone())), wrapped);
            let typed: Bytes = [&[ty][..], &payload].concat().into();
            proptest::prop_assert_eq!(
                from_wire(&Raw(alloy_rlp::encode(&typed).into())), typed);
        }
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
        let mut batch = BodyBatch::new(headers, pid(9));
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

    /// a second delivery of the proofs of a hash does not replace the stored ones: the cells
    /// of an honest peer are checked against the first delivery, not against a later one.
    #[test]
    fn a_second_blob_sidecar_delivery_does_not_overwrite_the_first() {
        let (a, b) = (pid(1), pid(2));
        let h = keccak256(b"blob tx");
        let first: CellProofs = (vec![vec![1; 48]], vec![vec![2; 48]]);
        let second: CellProofs = (vec![vec![1; 48]], vec![vec![3; 48]]);
        let mut s = BlobSidecars::default();
        s.insert(h, first.clone(), a);
        s.insert(h, second.clone(), b);
        assert_eq!(s.get(&h), Some(&first));
        assert_eq!(s.order.len(), 1);
        // a removed entry can be stored again, from another peer
        s.remove(&h);
        assert!(s.get(&h).is_none() && s.order.is_empty());
        s.insert(h, second.clone(), b);
        assert_eq!(s.get(&h), Some(&second));
        assert_eq!(s.len(), 1);
    }

    /// cells that fail against stored proofs blame their sender for its own proofs; against another
    /// peer's, one disagreeing sender blames nobody and keeps the sidecar, a second one blames the
    /// peer that delivered the proofs. Once another peer's cells of a column passed, a sender whose
    /// cells of only confirmed columns fail is blamed itself and the sidecar stays.
    #[test]
    fn bad_cells_blame_the_proofs_only_when_two_senders_disagree() {
        let (a, b, c, d) = (pid(1), pid(2), pid(3), pid(4));
        let h = keccak256(b"blob tx");
        let proofs = (vec![vec![1; 48]], vec![vec![2; 48]]);
        let mut s = BlobSidecars::default();
        s.insert(h, proofs.clone(), a);
        assert_eq!(s.dispute(&h, b, 1), None, "one cell sender: no verdict");
        assert_eq!(s.dispute(&h, b, 1), None, "nor when it repeats");
        assert!(s.contains_key(&h), "the sidecar stays");
        assert_eq!(s.dispute(&h, c, 1), Some(a), "a second sender blames a");
        assert!(!s.contains_key(&h));
        // its own proofs: the sender is at fault at once
        s.insert(h, proofs.clone(), a);
        assert_eq!(s.dispute(&h, a, 1), Some(a));
        assert!(!s.contains_key(&h));
        assert_eq!(s.dispute(&keccak256(b"other"), b, 1), None, "unknown hash");
        // a failure, an honest pass of columns 0-1, then two more failures there: the senders are blamed
        s.insert(h, proofs, a);
        assert_eq!(s.dispute(&h, b, 0b01), None);
        s.confirm(&h, c, 0b11);
        s.confirm(&h, a, 0b100); // the proofs' sender confirms nothing
        assert_eq!(
            s.dispute(&h, d, 0b01),
            Some(d),
            "confirmed column: d at fault"
        );
        assert_eq!(s.dispute(&h, b, 0b11), Some(b));
        assert!(s.contains_key(&h), "the confirmed sidecar stays");
        assert_eq!(s.dispute(&h, d, 0b110), None, "column 2 is not confirmed");
        assert_eq!(
            s.dispute(&h, c, 0b100),
            Some(a),
            "a second sender on it blames a"
        );
    }

    /// A sidecar of more blobs than any fork allows (10) is not cached, nine are, and any
    /// number of the largest honest sidecars stays within the byte cap.
    #[test]
    fn blob_sidecars_hold_no_oversized_entry_and_stay_under_the_byte_cap() {
        let cells = xone_evm::kzg::CELLS_PER_EXT_BLOB;
        let entry = |n: usize| (vec![vec![1u8; 48]; n], vec![vec![2u8; 48]; n * cells]);
        let h = |i: usize| B256::from(alloy_primitives::U256::from(i));
        let mut s = BlobSidecars::default();
        s.insert(h(0), entry(10), pid(1));
        assert!(!s.contains_key(&h(0)), "a 10-blob sidecar is cached");
        s.insert(
            h(0),
            (vec![vec![1u8; 48]; 9], vec![vec![2u8; 48]; 9]),
            pid(1),
        );
        assert!(
            s.contains_key(&h(0)),
            "a 9-blob version-0 sidecar is not cached"
        );
        for i in 1..=2 * MAX_BLOB_SIDECARS {
            s.insert(h(i), entry(6), pid(1));
        }
        let held: usize = s
            .map
            .values()
            .map(|((c, p), ..)| c.iter().chain(p).map(Vec::len).sum::<usize>())
            .sum();
        assert!(
            held <= MAX_BLOB_SIDECARS * 6 * (1 + cells) * 48,
            "{held} sidecar bytes held"
        );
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
            s.insert(h(i), (vec![vec![1]], vec![vec![2]]), a);
        }
        assert_eq!(s.len(), MAX_BLOB_SIDECARS);
        assert!(!s.contains_key(&h(0)) && s.get(&h(3 * MAX_BLOB_SIDECARS - 1)).is_some());
        // a second delivery does not replace the first
        let last = h(3 * MAX_BLOB_SIDECARS - 1);
        s.insert(last, (vec![vec![9]], vec![vec![9]]), b);
        assert_eq!(s.get(&last), Some(&(vec![vec![1]], vec![vec![2]])));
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

    /// EIP-8077 scheduling on announcements of the devnet version: a type-2 hash whose nonce is
    /// below its source's account nonce is not fetched, a frame transaction (type 6) with the same
    /// source and nonce is, and so is a second frame transaction with the same source and nonce
    /// (`<source, nonce>` is not its identity). The announced source and nonce are kept for the
    /// delivery check and leave with the delivery.
    #[test]
    fn sender_announce_skips_stale_nonces_but_never_frame_transactions() {
        use xone_net::eth::NewPooledHashes;
        let peer = PeerId::from([5u8; 64]);
        let src = Address::repeat_byte(0xaa);
        let ann = NewPooledHashes {
            types: vec![0x02u8, 0x06, 0x06, 0x02].into(),
            sizes: vec![100; 4],
            hashes: (1..=4u8).map(B256::repeat_byte).collect(),
            mask: None,
            sources: Some(vec![src; 4]),
            nonces: Some(vec![5, 5, 5, 1_000 + 5]),
        };
        let window: HashMap<Address, (u64, u64)> = [(src, (1_000, 1_000))].into_iter().collect();
        let mut a = Announced::default();
        let (take, _) = a.record_with(
            peer,
            &ann,
            Instant::now(),
            |_| false,
            |i, typ| Follower::announce_wanted(&ann, &window, i, typ),
        );
        let taken: Vec<B256> = take.iter().map(|(h, _)| *h).collect();
        assert_eq!(
            taken,
            vec![
                B256::repeat_byte(2),
                B256::repeat_byte(3),
                B256::repeat_byte(4)
            ]
        );
        let origin = a.origin_of(&peer).cloned().unwrap_or_default();
        assert_eq!(origin.get(&B256::repeat_byte(2)), Some(&(src, 5)));
        assert!(!origin.contains_key(&B256::repeat_byte(1)));
        // a fetched sender or nonce unlike the announced one is the peer's fault
        let announced = origin[&B256::repeat_byte(4)];
        assert!(xone_builder::txpool::announce::origin_mismatch(
            announced,
            (Address::repeat_byte(0xbb), 1_005)
        ));
        assert!(!xone_builder::txpool::announce::origin_mismatch(
            announced,
            (src, 1_005)
        ));
        a.delivered(&peer, &[B256::repeat_byte(4)].into_iter().collect());
        assert!(!a
            .origin_of(&peer)
            .is_some_and(|o| o.contains_key(&B256::repeat_byte(4))));
        // an announcement without sources (every shipped version) fetches as before
        let plain = NewPooledHashes {
            sources: None,
            nonces: None,
            hashes: (11..=14u8).map(B256::repeat_byte).collect(),
            ..ann.clone()
        };
        let (take, _) = a.record_with(
            peer,
            &plain,
            Instant::now(),
            |_| false,
            |i, typ| Follower::announce_wanted(&plain, &window, i, typ),
        );
        assert_eq!(take.len(), 4);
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
            sources: None,
            nonces: None,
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

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        /// Through any run of pushes and drains, the queue holds each `(peer, hash)` once,
        /// in arrival order, and never more than `MAX_BLOCK_WANTS`.
        #[test]
        fn prop_block_wants_stay_unique_and_bounded(
            run in crate::services::bounded_ops::ops(2_000, 1_200)
        ) {
            use crate::services::bounded_ops::Op;
            let wants = BlockWants::default();
            let mut model: Vec<(PeerId, B256)> = vec![];
            let key = |k: u32| {
                let peer = PeerId::from([u8::try_from(k % 4).unwrap(); 64]);
                (peer, B256::from(alloy_primitives::U256::from(k / 4)))
            };
            let drain = |wants: &BlockWants, model: &mut Vec<(PeerId, B256)>| {
                let got: Vec<_> = wants.take().into_iter().map(|w| (w.peer, w.hash)).collect();
                std::mem::take(model) == got
            };
            for op in run {
                match op {
                    Op::Push(k) => {
                        let (peer, hash) = key(k);
                        wants.push(peer, hash, 1);
                        if model.len() < MAX_BLOCK_WANTS && !model.contains(&(peer, hash)) {
                            model.push((peer, hash));
                        }
                    }
                    Op::Remove(_) => proptest::prop_assert!(drain(&wants, &mut model)),
                }
            }
            proptest::prop_assert!(drain(&wants, &mut model));
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        /// A `Cells` reply of `n` lists is accepted for exactly `want == n`, and only with
        /// cells of `CELL_BYTES`.
        #[test]
        fn prop_a_cells_reply_must_match_the_request(
            n in 0usize..300, want in 0usize..300, bad in 0usize..4096,
        ) {
            let empties = vec![0xc0u8; n];
            let mut wire = Vec::new();
            alloy_rlp::Header { list: true, payload_length: n }.encode(&mut wire);
            wire.extend_from_slice(&empties);
            proptest::prop_assert_eq!(
                decode_cells(&Raw(wire.into()), want).is_ok(),
                n == want
            );
            let one: Vec<Vec<Bytes>> = vec![vec![Bytes::from(vec![1u8; bad])]];
            proptest::prop_assert_eq!(
                decode_cells(&Raw(alloy_rlp::encode(&one).into()), 1).is_ok(),
                bad == CELL_BYTES
            );
        }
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
            if jobs.try_spawn(PeerId::from([0u8; 64]), || async move {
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
        assert!(jobs.try_spawn(PeerId::from([0u8; 64]), || async move {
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

    /// One peer holds at most [`SERVE_PER_PEER`] jobs, so another is still served.
    #[tokio::test]
    async fn one_peer_cannot_take_every_serving_job() {
        let mut jobs = ServeJobs::new(SERVING + SERVE_QUEUE);
        let gate = Arc::new(Semaphore::new(0));
        let flood = PeerId::from([1u8; 64]);
        let mut admitted = 0;
        for _ in 0..SERVING + SERVE_QUEUE {
            let g = gate.clone();
            if jobs.try_spawn(flood, || async move {
                let _p = g.acquire_owned().await;
            }) {
                admitted += 1;
            }
        }
        assert_eq!(admitted, SERVE_PER_PEER);
        let g = gate.clone();
        assert!(jobs.try_spawn(PeerId::from([2u8; 64]), || async move {
            let _p = g.acquire_owned().await;
        }));
        // the flooding peer's tickets come back when its jobs end
        gate.add_permits(SERVING + SERVE_QUEUE);
        for _ in 0..100 {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
            let g = gate.clone();
            if jobs.try_spawn(flood, || async move {
                let _p = g.acquire_owned().await;
            }) {
                return;
            }
        }
        panic!("the peer's tickets were not released");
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

    /// one `Transactions` message of 163,840 items is not decoded and recovered whole on the
    /// follower task; at most `MAX_TXS_PER_MESSAGE` are taken, in their order.
    #[test]
    fn one_transactions_message_is_capped() {
        use crate::config::TxIngress;
        let raws: Vec<Raw> = (0..MAX_TXS_PER_MESSAGE + 500)
            .map(|i| Raw(Bytes::from(i.to_be_bytes().to_vec())))
            .collect();
        let kept = ingress_filter(TxIngress::All, false, raws.clone());
        assert_eq!(kept.len(), MAX_TXS_PER_MESSAGE);
        assert_eq!(kept[..], raws[..MAX_TXS_PER_MESSAGE]);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(16))]
        /// Any message length, any ingress mode, either peer kind: never more than
        /// `MAX_TXS_PER_MESSAGE` come out, and when ordinary transactions are taken they are the
        /// first ones in order. Without the truncation a long message comes out whole.
        #[test]
        fn a_transactions_message_is_capped_for_any_length_and_ingress(
            extra in MAX_TXS_PER_MESSAGE + 1..2 * MAX_TXS_PER_MESSAGE,
            mode in 0u8..3,
            trusted in proptest::prelude::any::<bool>(),
        ) {
            use crate::config::TxIngress;
            let ingress = [TxIngress::All, TxIngress::Trusted, TxIngress::None][usize::from(mode)];
            let raws: Vec<Raw> = (0..extra)
                .map(|i| Raw(Bytes::from(i.to_be_bytes().to_vec())))
                .collect();
            let kept = ingress_filter(ingress, trusted, raws.clone());
            proptest::prop_assert!(kept.len() <= MAX_TXS_PER_MESSAGE);
            if ingress.takes(trusted) {
                proptest::prop_assert_eq!(&kept[..], &raws[..extra.min(MAX_TXS_PER_MESSAGE)]);
            }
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

    /// a `Cells` reply of millions of empty lists is refused on its item count, before the
    /// `Vec<Vec<Bytes>>` decode; a reply of the right count still decodes.
    #[test]
    fn a_cells_reply_is_counted_before_it_is_decoded() {
        let mut flood = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: 5_000_000,
        }
        .encode(&mut flood);
        flood.resize(flood.len() + 5_000_000, 0xc0);
        assert_eq!(
            decode_cells(&Raw(flood.into()), 1),
            Err("cells reply length mismatch")
        );
        let good: Vec<Vec<Bytes>> = vec![vec![Bytes::from(vec![1u8; CELL_BYTES])], vec![]];
        let wire = Raw(alloy_rlp::encode(&good).into());
        assert_eq!(decode_cells(&wire, 2), Ok(good));
        assert_eq!(decode_cells(&wire, 3), Err("cells reply length mismatch"));
        // round 2: one inner list of empty strings (0x80) is refused before it is decoded
        let empties: Vec<Vec<Bytes>> = vec![vec![Bytes::new(); 1000]];
        assert_eq!(
            decode_cells(&Raw(alloy_rlp::encode(&empties).into()), 1),
            Err("cell of the wrong size")
        );
        let short: Vec<Vec<Bytes>> = vec![vec![Bytes::from(vec![1u8; 4])]];
        assert_eq!(
            decode_cells(&Raw(alloy_rlp::encode(&short).into()), 1),
            Err("cell of the wrong size")
        );
        assert_eq!(
            decode_cells(&Raw(vec![0x80].into()), 0),
            Err("malformed cells")
        );
        // a declared length past the end of the item
        assert_eq!(
            decode_cells(&Raw(vec![0xc2, 0xc0].into()), 1),
            Err("malformed cells")
        );
    }

    /// a pushed V2 sibling of the head is not imported while the import gate is closed (disk
    /// guard or `admin_pauseBlockProcessing`); once the gate opens, the same push is stored beside the head.
    /// Fixture: the Gate D devnet run of `tests/sibling.rs` (block 64 of round 34, our head, and block 64 of
    /// round 35, its sibling).
    #[test]
    fn a_sibling_new_block_waits_for_the_import_gate() {
        use std::io::Read as _;
        use xone_sync::chain::ChainRead;
        let fx =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sibling");
        let dir = std::env::temp_dir().join(format!("xone-node-hunt182-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let gunzip = |name: &str| {
            let mut out = String::new();
            flate2::read::GzDecoder::new(std::fs::File::open(fx.join(name)).unwrap())
                .read_to_string(&mut out)
                .unwrap();
            out
        };
        std::fs::write(dir.join("genesis.json"), gunzip("genesis.json.gz")).unwrap();
        let cfg = crate::Config {
            override_genesis: Some(dir.join("genesis.json")),
            datadir: dir.join("node"),
            ..crate::Config::default()
        };
        let (_, spec, genesis) = crate::datadir::prepare_chain(&cfg).unwrap();
        let core = Arc::new(Core::open(spec, &genesis, &dir.join("node/xone"), 0).unwrap());
        let blocks: Vec<xone_net::eth::Block> = gunzip("blocks.jsonl.gz")
            .lines()
            .take(66)
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                let raw = alloy_primitives::hex::decode(v["raw"].as_str().unwrap()).unwrap();
                alloy_rlp::Decodable::decode(&mut &raw[..]).unwrap()
            })
            .collect();
        let body = |b: &xone_net::eth::Block| Body {
            transactions: b.transactions.iter().map(from_wire).collect(),
            uncles: b.uncles.clone(),
            withdrawals: b
                .withdrawals
                .as_ref()
                .map(|w| w.iter().map(|r| r.0.clone()).collect()),
        };
        for b in &blocks[1..=64] {
            core.import(b.header.clone(), body(b), now()).unwrap();
        }
        let sib = blocks[65].header.hash();
        let push = || {
            Box::new(xone_net::eth::NewBlock {
                block: blocks[65].clone(),
                td: alloy_primitives::U256::from(1u64),
            })
        };
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let mut f = Follower::for_test(core.clone());
        f.gate.set(true);
        rt.block_on(f.on_new_block(pid(1), push()));
        assert!(
            core.chain.reader().header(sib).is_none(),
            "a closed gate stores no sibling"
        );
        f.gate.set(false);
        rt.block_on(f.on_new_block(pid(1), push()));
        assert!(
            core.chain.reader().header(sib).is_some(),
            "stored once open"
        );
        assert_eq!(core.head().1, blocks[64].header.hash(), "beside the head");
        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// a header request does not read the history on the peer-events task. With an import
    /// holding the history write lock, `serve` returns at once; the answer is built on the serving pool.
    #[test]
    fn a_header_request_is_not_served_inline() {
        let dir = std::env::temp_dir().join(format!("xone-node-hunt088-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let f = Follower::for_test(core.clone());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut server = Server {
            core: core.clone(),
            peers: f.peers.clone(),
            pool: f.pool.clone(),
            serving: Arc::new(Semaphore::new(SERVING)),
            jobs: ServeJobs::new(SERVING + SERVE_QUEUE),
            budget: None,
            serve_cells: false,
        };
        let msg = Message::GetBlockHeaders {
            id: Some(1),
            query: xone_net::eth::GetHeaders {
                origin: Origin::Number(0),
                amount: 192,
                skip: 0,
                reverse: false,
            },
        };
        let held = core.hist.write();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = rt.handle().clone();
        let t = std::thread::spawn(move || {
            let _in_rt = handle.enter();
            server.serve(&pid(1), &msg);
            let _ = tx.send(());
            server
        });
        let returned = rx.recv_timeout(Duration::from_secs(2)).is_ok();
        drop(held);
        drop(t.join().unwrap());
        assert!(returned, "serve waited for the history lock");
        drop((f, rt));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// EIP-8408 between two nodes in process: a sampler and a provider negotiate eth/73 over
    /// real RLPx sessions, the sampler sends an indexed `GetCells`, and the provider's server
    /// answers from its held custody cells. The answer holds only the held subset (per
    /// transaction), passes the same mask-table validation a requester runs, and has the cells in
    /// blob order, then column order. A provider without `--net.serve-cells` sends nothing. The
    /// flags go through the node's own `cell_net`, the request through `for_server`, and the
    /// answer through the serving pool.
    #[test]
    fn a_sampler_gets_its_cells_from_a_provider_over_eth73() {
        use xone_net::eth::indexed;
        use xone_net::peers::Event;
        // the flags as the node reads them: off, `--net.serve-cells`, `--net.eth73`
        let p2p = |eth73: bool, serve_cells: bool| {
            let mut p = crate::config::Config::default().p2p;
            (p.eth73, p.serve_cells) = (eth73, serve_cells);
            p
        };
        let (off_versions, off_serves) = crate::services::cell_net(&p2p(false, false), vec![72]);
        let (sc_versions, sc_serves) = crate::services::cell_net(&p2p(false, true), vec![72]);
        let (versions, serves) = crate::services::cell_net(&p2p(true, false), vec![72]);
        assert_eq!((off_versions, off_serves), (vec![72], false));
        assert_eq!((sc_versions, sc_serves), (vec![72], true));
        assert_eq!((versions.clone(), serves), (vec![73, 72], true));
        let dir = std::env::temp_dir().join(format!("xone-node-eth73-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let f = Follower::for_test(core.clone());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let cfg = || {
            let mut c = xone_net::peers::Config::new("eth73", 5551, B256::repeat_byte(0x42));
            c.ethereum_rules = true;
            c.versions = versions.clone();
            c
        };
        let key = |b: u8| secp256k1::SecretKey::from_secret_bytes([b; 32]).unwrap();
        let (provider, mut prx) = Peers::new(cfg(), key(0x11));
        let (sampler, mut srx) = Peers::new(cfg(), key(0x12));
        let (a, b) = tokio::io::duplex(1 << 20);
        let (to_sampler, to_provider) = rt.block_on(async {
            tokio::join!(
                provider.attach(a, None),
                sampler.attach(b, Some(provider.id()))
            )
        });
        let (to_sampler, to_provider) = (to_sampler.unwrap(), to_provider.unwrap());
        let mask = |cols: &[usize]| {
            let mut m = [0u8; 16];
            for c in cols {
                m[c / 8] |= 1 << (c % 8);
            }
            m
        };
        let cell =
            |b: usize, col: usize| Bytes::from(vec![u8::try_from(b * 16 + col).unwrap(); 2048]);
        // the provider holds columns 3, 9 and 70 of a two-blob transaction
        let x = B256::repeat_byte(0x8a);
        let held: Vec<Bytes> = (0..2)
            .flat_map(|b| [3, 9, 70].into_iter().map(move |c| cell(b, c)))
            .collect();
        crate::services::custody::held().record(x, pid(9), &mask(&[3, 9, 70]), 2, &held, false);
        // the process-wide entry goes even when an assertion below fails
        struct Forget(B256);
        impl Drop for Forget {
            fn drop(&mut self) {
                crate::services::custody::held().remove(&self.0);
            }
        }
        let _forget = Forget(x);
        let ask = Message::GetCellsIndexed {
            id: Some(5),
            hashes: vec![x, B256::repeat_byte(0x8b)],
            masks: vec![mask(&[3, 9, 100]), mask(&[70])],
            mask_ids: vec![0, 1],
        };
        let next = |rx: &mut tokio::sync::mpsc::Receiver<Event>, wait: Duration| {
            rt.block_on(async {
                loop {
                    match timeout(wait, rx.recv()).await {
                        Ok(Some(Event::Message { peer, msg, .. })) => return Some((peer, msg)),
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => return None,
                    }
                }
            })
        };
        let server = |serve_cells| Server {
            core: core.clone(),
            peers: provider.clone(),
            pool: f.pool.clone(),
            serving: Arc::new(Semaphore::new(SERVING)),
            jobs: ServeJobs::new(SERVING + SERVE_QUEUE),
            budget: None,
            serve_cells,
        };
        // off: the request arrives and gets no answer
        sampler.send(&to_provider, ask.clone()).unwrap();
        let (peer, got) = next(&mut prx, Duration::from_secs(10)).unwrap();
        assert_eq!((peer, &got), (to_sampler, &ask));
        assert!(
            for_server(&got),
            "the peer-events task hands GetCells to the server"
        );
        let mut off = server(off_serves);
        off.serve(&peer, &got);
        assert!(next(&mut srx, Duration::from_millis(500)).is_none());
        // on: the held subset of the first transaction, the unknown one left out
        sampler.send(&to_provider, ask.clone()).unwrap();
        let (peer, got) = next(&mut prx, Duration::from_secs(10)).unwrap();
        // the answer is built on the serving pool: the server must live until it is sent
        let mut on = server(serves);
        on.serve(&peer, &got);
        let (from, reply) = next(&mut srx, Duration::from_secs(10)).unwrap();
        assert_eq!(from, to_provider);
        let Message::CellsIndexed {
            id,
            hashes,
            cells,
            masks,
            mask_ids,
        } = reply
        else {
            panic!("not an indexed Cells: {reply:?}");
        };
        assert_eq!(id, Some(5));
        assert_eq!(hashes, vec![x]);
        assert_eq!(
            (masks.clone(), mask_ids.clone()),
            (vec![mask(&[3, 9])], vec![0])
        );
        indexed::validate(&hashes, &masks, &mask_ids, true).unwrap();
        let cells: Vec<Vec<Bytes>> = alloy_rlp::decode_exact(&cells.0).unwrap();
        assert_eq!(
            cells,
            vec![vec![cell(0, 3), cell(0, 9), cell(1, 3), cell(1, 9)]]
        );
        drop((off, on, provider, sampler, f));
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// cells that fail against proofs another peer delivered do not disconnect the cell
    /// sender, and one such sender does not drop the sidecar (random cells from an attacker
    /// would otherwise drop an honest sidecar for free); a second one does. Cells that fail against
    /// the sender's own sidecar still disconnect it.
    #[test]
    fn cells_failing_another_peers_sidecar_drop_the_sidecar_not_the_peer() {
        let dir = std::env::temp_dir().join(format!("xone-node-hunt086-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let mut f = Follower::for_test(core);
        let (a, b, c) = (pid(1), pid(2), pid(3));
        let hash = B256::repeat_byte(0x33);
        let garbage = (vec![vec![0u8; 48]], vec![vec![0u8; 48]; 128]);
        let cells = [Bytes::from(vec![0u8; 2048])];
        f.blob_sidecars.insert(hash, garbage.clone(), a);
        assert!(
            f.verify_cell_delivery(b, &hash, &cells, [0xff; 16]),
            "b is kept"
        );
        assert!(
            f.blob_sidecars.contains_key(&hash),
            "one disagreeing sender keeps the sidecar"
        );
        assert!(
            f.verify_cell_delivery(c, &hash, &cells, [0xff; 16]),
            "c is kept"
        );
        assert!(
            !f.blob_sidecars.contains_key(&hash),
            "the sidecar is forgotten"
        );
        f.blob_sidecars.insert(hash, garbage, b);
        assert!(
            !f.verify_cell_delivery(b, &hash, &cells, [0xff; 16]),
            "its own sidecar"
        );
        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        /// Through any run of deliveries and removals, the stored proofs of a hash are the
        /// first ones delivered (a later delivery never overwrites them), and the first cell
        /// sender that disagrees with another peer's proofs neither blames that peer nor drops them.
        #[test]
        fn prop_a_stored_sidecar_is_the_first_delivery(
            run in crate::services::bounded_ops::ops(40, 200)
        ) {
            use crate::services::bounded_ops::Op;
            let mut s = BlobSidecars::default();
            let mut model: HashMap<B256, (u8, u8)> = HashMap::new();
            let hash = |k: u32| B256::from(alloy_primitives::U256::from(k / 4));
            for op in run {
                match op {
                    Op::Push(k) => {
                        let tag = u8::try_from(k).unwrap();
                        s.insert(hash(k), (vec![vec![tag; 48]], vec![vec![tag; 48]; 128]), pid(tag % 4 + 1));
                        model.entry(hash(k)).or_insert((tag, tag % 4 + 1));
                    }
                    Op::Remove(k) => {
                        s.remove(&hash(k));
                        model.remove(&hash(k));
                    }
                }
            }
            let held: usize = s.map.values().map(|(v, ..)| cell_proofs_bytes(v)).sum();
            proptest::prop_assert_eq!(s.bytes, held);
            for (h, (tag, owner)) in &model {
                proptest::prop_assert_eq!(s.get(h).unwrap().0[0][0], *tag);
                let other = pid(if *owner == 9 { 8 } else { 9 });
                proptest::prop_assert_eq!(s.dispute(h, other, 1), None);
                proptest::prop_assert!(s.contains_key(h));
            }
        }
    }

    /// a delivered transaction the pool refuses earns its sender no first-sender
    /// slot, so junk deliveries cannot evict honest peers' inclusion credit.
    #[test]
    fn a_refused_delivery_takes_no_first_sender_slot() {
        let dir =
            std::env::temp_dir().join(format!("xone-node-refused-delivery-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let mut f = Follower::for_test(core);
        let g = Arc::new(super::super::txgossip::TxGossip::new(
            f.peers.clone(),
            pid(9),
        ));
        f.pool.set_gossip(g.clone());
        f.txs.open();
        let junk = Raw(Bytes::from_static(&[0xc1, 0x01]));
        let hash = keccak256(&junk.0);
        f.on_txs(pid(1), &[junk]);
        assert_eq!(f.bad_txs.get(&pid(1)), Some(&1), "the pool refused it");
        assert_eq!(g.first_sender(&hash), None);
        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// a peer set aside for invalid transactions is not read until the set-aside ends: its
    /// transactions are not decoded or charged again, and its announcements ask nothing.
    #[test]
    fn a_set_aside_peer_is_not_read_again() {
        let dir = std::env::temp_dir().join(format!("xone-node-aside-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let mut f = Follower::for_test(core);
        f.txs.open();
        let junk = |i: u32| {
            Raw(Bytes::from(
                [&[0xf8u8, 0x01][..], &i.to_be_bytes()].concat(),
            ))
        };
        let first: Vec<_> = (0..40).map(junk).collect();
        f.on_txs(pid(1), &first);
        assert!(
            f.banned.contains_key(&pid(1)),
            "32 permanent refusals set the peer aside"
        );
        let before = f.bad_txs.get(&pid(1)).copied().unwrap_or(0);
        // fewer than the limit, so a peer that is read again shows them in its strike count
        let more: Vec<_> = (40..71).map(junk).collect();
        f.on_txs(pid(1), &more);
        let after = f.bad_txs.get(&pid(1)).copied().unwrap_or(0);
        assert_eq!(
            after, before,
            "the txs of a set-aside peer were decoded and charged again"
        );
        let ann = xone_net::eth::NewPooledHashes {
            types: vec![2u8].into(),
            sizes: vec![100],
            hashes: vec![B256::repeat_byte(0x77)],
            mask: None,
            sources: None,
            nonces: None,
        };
        let id = f.next_id;
        f.on_announce(pid(1), &ann);
        assert_eq!(
            f.next_id, id,
            "an announcement of a set-aside peer was fetched"
        );
        drop(f);
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A peer that delivers a PROOF-frame transaction (type 6, which `is_blob_type`
    /// covers) stays connected once `proofFramesTime` is on, over both `Transactions` and
    /// `PooledTransactions`; with `bogotaTime` alone the payload does not decode and it is dropped.
    #[test]
    fn a_peer_delivering_a_frame_transaction_stays_connected_from_bogota() {
        use super::super::proof_fixtures::{genesis_json, proof_tx};
        let raw = Raw(proof_tx(vec![]));
        let run = |proof: bool, pooled: bool| {
            let json = genesis_json(proof);
            let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
            let g = xone_chainspec::Genesis::from_json(&json).unwrap();
            let dir = std::env::temp_dir().join(format!(
                "xone-node-proof-peer-{proof}-{pooled}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let core = Arc::new(Core::open(spec, &g, &dir.join("xone"), 0).unwrap());
            let rt = tokio::runtime::Runtime::new().unwrap();
            let _in_rt = rt.enter();
            let mut f = Follower::for_test(core);
            f.txs.open();
            let p = pid(1);
            connect(&mut f, p, 1);
            if pooled {
                f.on_pooled(p, std::slice::from_ref(&raw));
            } else {
                f.on_txs(p, std::slice::from_ref(&raw));
            }
            let kept = f.known.contains_key(&p);
            drop(f);
            let _ = std::fs::remove_dir_all(&dir);
            kept
        };
        for pooled in [false, true] {
            assert!(run(true, pooled), "Bogota, pooled={pooled}");
            assert!(!run(false, pooled), "before Bogota, pooled={pooled}");
        }
    }

    /// A chain that schedules Bogota while its head is still before it (a node syncing from
    /// genesis): a peer that gossips a frame transaction (type 6) stays connected over both
    /// `Transactions` and `PooledTransactions`, is not charged for it, and the pool does not take it.
    #[test]
    fn a_frame_transaction_before_a_scheduled_bogota_is_skipped_not_dropped() {
        use super::super::proof_fixtures::{genesis_json, proof_tx};
        let raw = Raw(proof_tx(vec![]));
        for pooled in [false, true] {
            let json =
                genesis_json(true).replace(r#""bogotaTime":0"#, r#""bogotaTime":4000000000"#);
            let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
            let g = xone_chainspec::Genesis::from_json(&json).unwrap();
            let dir = std::env::temp_dir().join(format!(
                "xone-node-frame-skip-{pooled}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let core = Arc::new(Core::open(spec, &g, &dir.join("xone"), 0).unwrap());
            let rt = tokio::runtime::Runtime::new().unwrap();
            let _in_rt = rt.enter();
            let mut f = Follower::for_test(core);
            f.txs.open();
            assert!(!f.pool.frame_txs_on() && f.pool.frame_txs_scheduled());
            let p = pid(1);
            connect(&mut f, p, 1);
            if pooled {
                f.on_pooled(p, std::slice::from_ref(&raw));
            } else {
                f.on_txs(p, std::slice::from_ref(&raw));
            }
            assert!(f.known.contains_key(&p), "peer dropped, pooled={pooled}");
            assert_eq!(
                f.bad_txs.get(&p).copied().unwrap_or(0),
                0,
                "peer charged, pooled={pooled}"
            );
            assert!(
                !f.banned.contains_key(&p),
                "peer set aside, pooled={pooled}"
            );
            drop(f);
            drop(rt);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A blob-less wrapper whose proofs list does not hold one 48-byte cell proof per
    /// cell of each commitment is refused before its sidecar is cached.
    #[test]
    fn a_blobless_wrapper_with_an_uncounted_proofs_list_is_not_cached() {
        use alloy_primitives::{Address, U256};
        use alloy_rlp::Encodable;
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let c = vec![0xc0u8; 48];
        let vh = xone_evm::kzg::versioned_hash(&c);
        let wrapper = |proofs: Vec<Bytes>| {
            let mut b = Vec::new();
            1u64.encode(&mut b);
            0u64.encode(&mut b);
            U256::from(1).encode(&mut b);
            U256::from(1).encode(&mut b);
            21000u64.encode(&mut b);
            Address::repeat_byte(1).encode(&mut b);
            U256::ZERO.encode(&mut b);
            Bytes::new().encode(&mut b);
            Vec::<Bytes>::new().encode(&mut b);
            1u128.encode(&mut b);
            vec![vh].encode(&mut b);
            0u8.encode(&mut b);
            U256::from(1).encode(&mut b);
            U256::from(1).encode(&mut b);
            let mut w = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: b.len(),
            }
            .encode(&mut w);
            w.extend(b);
            1u8.encode(&mut w);
            Vec::<Bytes>::new().encode(&mut w);
            vec![Bytes::from(c.clone())].encode(&mut w);
            proofs.encode(&mut w);
            let mut raw = vec![3u8];
            alloy_rlp::Header {
                list: true,
                payload_length: w.len(),
            }
            .encode(&mut raw);
            raw.extend(w);
            Raw(alloy_rlp::encode(Bytes::from(raw)).into())
        };
        let held = |proofs: Vec<Bytes>| {
            let mut f = follower("h5445");
            let p = pid(1);
            connect(&mut f, p, 1);
            f.on_pooled(p, &[wrapper(proofs)]);
            f.blob_sidecars
                .map
                .values()
                .map(|(cp, ..)| cp.1.len())
                .sum::<usize>()
        };
        let cells = xone_evm::kzg::CELLS_PER_EXT_BLOB;
        assert_eq!(held(vec![Bytes::new(); 100_000]), 0, "empty proofs cached");
        assert_eq!(
            held(vec![Bytes::from(vec![0u8; 48]); cells + 1]),
            0,
            "an extra cell proof cached"
        );
    }

    /// A signed blob-less wrapper of `version` from `k` at `nonce` with `blobs` blobs and their
    /// proofs (one per blob for version 0, the cell proofs for version 1), as a
    /// `PooledTransactions` item; without `valid_sig` its `r` is zero.
    fn signed_blobless_wrapper(
        k: &secp256k1::SecretKey,
        chain: u64,
        nonce: u64,
        version: u8,
        blobs: usize,
        valid_sig: bool,
    ) -> Raw {
        use alloy_primitives::{Address, U256};
        use alloy_rlp::Encodable;
        let mut c = vec![0u8; 48];
        c[0] = 0xc0;
        let vh = xone_evm::kzg::versioned_hash(&c);
        let list = |p: Vec<u8>| {
            let mut out = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: p.len(),
            }
            .encode(&mut out);
            out.extend(p);
            out
        };
        let body = |sig: Option<(u8, U256, U256)>| {
            let mut p = Vec::new();
            chain.encode(&mut p);
            nonce.encode(&mut p);
            U256::from(2_000_000_000u64).encode(&mut p);
            U256::from(3_000_000_000u64).encode(&mut p);
            21000u64.encode(&mut p);
            Address::repeat_byte(1).encode(&mut p);
            U256::ZERO.encode(&mut p);
            Bytes::new().encode(&mut p);
            Vec::<Bytes>::new().encode(&mut p);
            10u128.encode(&mut p);
            vec![vh; blobs].encode(&mut p);
            if let Some((y, r, s)) = sig {
                y.encode(&mut p);
                r.encode(&mut p);
                s.encode(&mut p);
            }
            list(p)
        };
        let mut pre = vec![3u8];
        pre.extend(body(None));
        let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
            secp256k1::Message::from_digest(keccak256(&pre).0),
            k,
        );
        let (id, rs) = sig.serialize_compact();
        let r = if valid_sig {
            U256::from_be_slice(&rs[..32])
        } else {
            U256::ZERO
        };
        let mut w = body(Some((u8::from(id), r, U256::from_be_slice(&rs[32..]))));
        let per = if version == 0 {
            1
        } else {
            version.encode(&mut w);
            xone_evm::kzg::CELLS_PER_EXT_BLOB
        };
        Vec::<Bytes>::new().encode(&mut w);
        vec![Bytes::from(c.clone()); blobs].encode(&mut w);
        vec![Bytes::from(c); blobs * per].encode(&mut w);
        let mut raw = vec![3u8];
        raw.extend(list(w));
        Raw(alloy_rlp::encode(Bytes::from(raw)).into())
    }

    /// A node core on a fresh chain, for the serving path of block access lists.
    fn bal_core(tag: &str) -> (Arc<Core>, std::path::PathBuf) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let (f, dir) = blob_follower(&format!("bal-{tag}"), "");
        (f.core.clone(), dir)
    }

    fn bal_block(i: usize) -> B256 {
        B256::from(alloy_primitives::U256::from(i as u64 + 1))
    }

    /// A raw access list: an RLP list holding one string of `len` bytes.
    fn bal_raw(i: usize, len: usize) -> Bytes {
        alloy_rlp::encode(vec![Bytes::from(vec![i as u8; len])]).into()
    }

    /// EIP-8159: the access list of a block executed recently is served as kept; a block this
    /// node does not hold is the empty string (`0x80`), and the rest of the request is answered.
    #[test]
    fn a_peer_gets_the_access_list_of_a_recent_block() {
        let (core, dir) = bal_core("recent");
        let empty = Raw(Bytes::from_static(&[0x80]));
        let (a, b) = (bal_raw(1, 40), bal_raw(2, 300));
        core.hist.remember_bal(bal_block(1), a.clone());
        core.hist.remember_bal(bal_block(2), b.clone());
        let got = access_lists_served(&core, &[bal_block(1), bal_block(9), bal_block(2)], None);
        assert_eq!(got, vec![Raw(a), empty, Raw(b)]);
        drop(core);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only the last [`super::super::core::BAL_CACHE_BLOCKS`] executed blocks are held: the
    /// oldest one past that window and an unknown block are unavailable, the oldest kept one is
    /// still served.
    #[test]
    fn an_access_list_out_of_the_kept_window_is_unavailable() {
        let (core, dir) = bal_core("window");
        let empty = Raw(Bytes::from_static(&[0x80]));
        let kept = super::super::core::BAL_CACHE_BLOCKS;
        for i in 0..=kept {
            core.hist.remember_bal(bal_block(i), bal_raw(i, 8));
        }
        let unknown = bal_block(kept + 50);
        let got = access_lists_served(
            &core,
            &[bal_block(0), bal_block(1), bal_block(kept), unknown],
            None,
        );
        assert_eq!(
            got,
            vec![
                empty.clone(),
                Raw(bal_raw(1, 8)),
                Raw(bal_raw(kept, 8)),
                empty
            ]
        );
        drop(core);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Served lists keep the response limits: at most [`MAX_SERVE`] entries, the answer stops at
    /// the list that takes it past [`SOFT_LIMIT`] (the first one is always sent), and with the
    /// `--p2p.maxupload` budget spent every block is unavailable.
    #[test]
    fn served_access_lists_keep_the_response_limits() {
        let (core, dir) = bal_core("limits");
        let empty = Raw(Bytes::from_static(&[0x80]));
        let half = SOFT_LIMIT / 2 + 16;
        for i in 0..3 {
            core.hist.remember_bal(bal_block(i), bal_raw(i, half));
        }
        let big = [bal_block(0), bal_block(1), bal_block(2)];
        let got = access_lists_served(&core, &big, None);
        assert_eq!(
            got,
            vec![Raw(bal_raw(0, half))],
            "the soft limit does not hold"
        );
        let many: Vec<B256> = (0..MAX_SERVE + 10).map(|i| bal_block(i + 1000)).collect();
        assert_eq!(access_lists_served(&core, &many, None).len(), MAX_SERVE);
        // a one-byte budget: the first answer spends it, the next one serves nothing
        let budget = super::super::upload_budget::UploadBudget::new(1, std::time::Instant::now());
        let first = access_lists_served(&core, &big[..1], Some(&budget));
        assert_eq!(first, vec![Raw(bal_raw(0, half))]);
        let spent = access_lists_served(&core, &big[..1], Some(&budget));
        assert_eq!(
            spent,
            vec![empty],
            "a spent budget still serves access lists"
        );
        drop(core);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A follower, its intake gate closed, on an Ethereum-rules chain from Cancun and Prague at
    /// genesis plus `forks` (extra `config` JSON), with no funded account.
    fn blob_follower(tag: &str, forks: &str) -> (Follower, std::path::PathBuf) {
        let json = format!(
            r#"{{"config": {{"chainId": 1337, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0,
            "eip158Block": 0, "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0,
            "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0, "mergeNetsplitBlock": 0,
            "terminalTotalDifficulty": 0, "terminalTotalDifficultyPassed": true, "shanghaiTime": 0,
            "cancunTime": 0, "pragueTime": 0{forks}}},
            "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x0", "nonce": "0x0",
            "baseFeePerGas": "0x3b9aca00",
            "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "coinbase": "0x0000000000000000000000000000000000000000",
            "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "extraData": "0x", "alloc": {{}}}}"#
        );
        let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
        let g = xone_chainspec::Genesis::from_json(&json).unwrap();
        let dir =
            std::env::temp_dir().join(format!("xone-node-h5445-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Arc::new(Core::open(spec, &g, &dir.join("xone"), 0).unwrap());
        let mut f = Follower::for_test(core);
        connect(&mut f, pid(1), 1);
        (f, dir)
    }

    /// The consensus hash of a `PooledTransactions` item.
    fn pooled_hash(r: &Raw) -> B256 {
        keccak256(xone_executor::tx::consensus_encoding(&from_wire(r)).unwrap())
    }

    /// On Osaka a delivered blob sidecar is cached once its transaction passes the
    /// stateless checks (geth `ValidateTxBasics` before `BlobBuffer.AddTx`), with the intake gate
    /// closed and from an unfunded sender; a bad signature, or more than the fork's six blobs,
    /// leaves nothing behind.
    #[test]
    fn a_blob_sidecar_is_cached_after_the_basic_checks_even_with_the_intake_gate_closed() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let k = secp256k1::SecretKey::from_secret_bytes([8; 32]).unwrap();
        let (mut f, dir) = blob_follower("osaka", r#", "osakaTime": 0"#);
        let p = pid(1);
        f.on_pooled(p, &[signed_blobless_wrapper(&k, 1337, 0, 1, 1, false)]);
        assert_eq!(
            f.blob_sidecars.len(),
            0,
            "a bad signature's sidecar is cached"
        );
        f.on_pooled(p, &[signed_blobless_wrapper(&k, 1337, 0, 1, 7, true)]);
        assert_eq!(f.blob_sidecars.len(), 0, "a 7-blob Osaka sidecar is cached");
        let good = signed_blobless_wrapper(&k, 1337, 0, 1, 1, true);
        f.on_pooled(p, std::slice::from_ref(&good));
        assert_eq!(
            f.blob_sidecars
                .get(&pooled_hash(&good))
                .map(|(c, p)| (c.len(), p.len())),
            Some((1, xone_evm::kzg::CELLS_PER_EXT_BLOB)),
            "a valid sidecar is not cached while the intake gate is closed"
        );
        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The blob limit is the fork's: on Prague (nine per transaction) a version-0 sidecar
    /// of nine blobs is cached and one of ten is not.
    #[test]
    fn a_prague_sidecar_of_nine_blobs_is_cached_and_of_ten_is_not() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let k = secp256k1::SecretKey::from_secret_bytes([8; 32]).unwrap();
        let (mut f, dir) = blob_follower("prague", "");
        let p = pid(1);
        let ten = signed_blobless_wrapper(&k, 1337, 0, 0, 10, true);
        f.on_pooled(p, std::slice::from_ref(&ten));
        assert_eq!(
            f.blob_sidecars.len(),
            0,
            "a 10-blob Prague sidecar is cached"
        );
        let nine = signed_blobless_wrapper(&k, 1337, 0, 0, 9, true);
        f.on_pooled(p, std::slice::from_ref(&nine));
        assert_eq!(
            f.blob_sidecars
                .get(&pooled_hash(&nine))
                .map(|(c, p)| (c.len(), p.len())),
            Some((9, 9)),
            "a 9-blob Prague sidecar is not cached"
        );
        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// a received block that extends the head is relayed to every other peer that has not
    /// announced it, on a version with `NewBlock`; never back to its sender.
    #[test]
    fn a_received_block_is_relayed_to_the_peers_without_it() {
        let hash = B256::repeat_byte(5);
        let peer = |version, head| Peer {
            version,
            rank: 0,
            head,
            cap: PeerCap::default(),
        };
        let known: HashMap<PeerId, Peer> = [
            (pid(1), peer(100, B256::ZERO)),
            (pid(2), peer(101, B256::ZERO)),
            (pid(3), peer(100, hash)),
            (pid(4), peer(69, B256::ZERO)),
            (pid(5), peer(68, B256::ZERO)),
        ]
        .into();
        let mut got = relay_targets(&known, &pid(1), hash);
        got.sort();
        assert_eq!(got, vec![pid(2), pid(5)]);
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

    /// Blocks `1..=n` of the Apothem replay vector.
    fn apothem_blocks(n: usize) -> Vec<xone_net::eth::Block> {
        use std::io::BufRead;
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../conformance/vectors/replay/apothem-0-1800.jsonl.gz"
        );
        let gz = flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap());
        std::io::BufReader::new(gz)
            .lines()
            .skip(1)
            .take(n)
            .map(|line| {
                let v: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
                let raw = alloy_primitives::hex::decode(v["raw"].as_str().unwrap()).unwrap();
                alloy_rlp::Decodable::decode(&mut &raw[..]).unwrap()
            })
            .collect()
    }

    fn body_of(b: &xone_net::eth::Block) -> Body {
        Body {
            transactions: b.transactions.iter().map(from_wire).collect(),
            uncles: b.uncles.clone(),
            withdrawals: None,
        }
    }

    /// A follower over an Apothem store that holds blocks `1..=n` of the replay vector. No peer is
    /// connected, so no request leaves: `next_id` counts the requests the follower built.
    fn apothem_follower(tag: &str, n: usize) -> Follower {
        let net = xone_chainspec::Network::Apothem;
        let dir = std::env::temp_dir().join(format!("xone-follower-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        for b in apothem_blocks(n) {
            core.import(b.header.clone(), body_of(&b), now()).unwrap();
        }
        let key = secp256k1::SecretKey::from_secret_bytes([3; 32]).unwrap();
        let (peers, _) = Peers::new(xone_net::peers::Config::new("t", 51, B256::ZERO), key);
        Follower {
            snap: mpsc::channel(1).0,
            pool: Arc::new(PoolShared::new(core.clone()).unwrap()),
            core,
            peers,
            progress: Arc::default(),
            known: HashMap::new(),
            banned: HashMap::new(),
            rested: HashMap::new(),
            started: Instant::now(),
            bad_txs: HashMap::new(),
            next_id: 0,
            pending_cells: HashSet::new(),
            avail: super::super::custody::Availability::default(),
            ann: Announced::default(),
            blob_sidecars: BlobSidecars::default(),
            #[cfg(feature = "pq-devnet")]
            pq: None,
            #[cfg(feature = "pq-devnet")]
            epoch_prover: None,
            #[cfg(feature = "pq-devnet")]
            epoch_attestation_signer: None,
            #[cfg(feature = "pq-devnet")]
            epoch_attestations: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            epoch_attested: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            epoch_proved_or_queued: std::collections::BTreeSet::new(),
            pending_cell_replies: PendingCellReplies::default(),
            tx_reqs: TxRequests::default(),
            inflights: HashMap::new(),
            batch: None,
            bft: None,
            gate: Default::default(),
            stop_at: None,
            halt: Default::default(),
            txs: TxIntake::default(),
            ingress: Default::default(),
            wants: BlockWants::default(),
            mark: Mark::default(),
            bft_dropped: 0,
            bft_ahead: 0,
            bft_rate: BftRate::default(),
            deferred: Vec::new(),
            future: FutureQueue::default(),
            clock: now,
        }
    }

    fn connect(f: &mut Follower, p: PeerId, rank: u64) {
        let head = f.core.head().1;
        f.known.insert(
            p,
            Peer {
                version: 100,
                rank,
                head,
                cap: PeerCap::default(),
            },
        );
    }

    fn pending(f: &mut Follower, p: PeerId, stage: Stage) {
        let now = Instant::now();
        f.inflights.insert(
            p,
            Inflight {
                peer: p,
                id: 0,
                stage,
                deadline: now + REQUEST_TIMEOUT,
                sent: now,
            },
        );
    }

    /// How long `p` is still set aside.
    fn aside(f: &Follower, p: PeerId) -> Duration {
        f.banned.get(&p).map_or(Duration::ZERO, |t| {
            t.saturating_duration_since(Instant::now())
        })
    }

    static TEST_CLOCK: AtomicU64 = AtomicU64::new(0);

    fn test_clock() -> u64 {
        TEST_CLOCK.load(Ordering::Relaxed)
    }

    /// A parked block `number`, due at `time`.
    fn parked(number: u64, time: u64) -> Parked {
        let header = Header {
            number,
            timestamp: time,
            ..Header::default()
        };
        Parked {
            header,
            body: Body::default(),
            peer: pid(1),
        }
    }

    /// An announcement is counted for the received-time metric and writes no stderr line: the
    /// per-announcement line is a debug event, not an unconditional `eprintln!`.
    #[test]
    fn a_receive_is_counted_and_not_printed() {
        let f = apothem_follower("log-receive", 1);
        let hash = B256::repeat_byte(0x77);
        let n = f.core.head().0 + 1;
        f.log_receive("NewBlockHashes", n, hash, &pid(1));
        f.core.import_tallies.head(hash, u64::MAX);
        assert_ne!(
            f.core
                .import_tallies
                .head_received_ms
                .load(std::sync::atomic::Ordering::Relaxed),
            u64::MAX,
            "the first arrival was remembered"
        );
        let src = include_str!("chain.rs");
        assert!(
            !src.contains(concat!("eprintln!(\n", "            \"chain: received")),
            "log_receive must not print on stderr"
        );
        assert!(!src.contains(concat!("\"chain: received ", "Status")));
    }

    /// The queue keeps a block only inside the window and above the head, hands each block out once when its
    /// time has come, drops stale ones, and never holds more than [`FUTURE_PARKED`].
    #[test]
    fn the_future_queue_is_bounded_and_hands_each_block_out_once() {
        let mut q = FutureQueue::default();
        // inside the window, above the head: kept; the same block twice: kept once
        assert!(q.park(100, 5, parked(6, 101)));
        assert!(!q.park(100, 5, parked(6, 101)));
        // further ahead than the window, and not above the head: refused
        assert!(!q.park(100, 5, parked(7, 100 + FUTURE_WINDOW + 1)));
        assert!(!q.park(100, 5, parked(5, 101)));
        assert_eq!(q.held.len(), 1);
        // not due yet: nothing; due: handed out once
        assert!(q.take_due(100, 5).is_empty());
        let due = q.take_due(101, 5);
        assert_eq!(due.len(), 1);
        assert!(q.take_due(200, 5).is_empty());
        // a block the head has passed is dropped, not handed out
        assert!(q.park(100, 5, parked(6, 101)));
        assert!(q.take_due(101, 6).is_empty());
        assert!(q.held.is_empty());
        // full: a block later than all held is refused, an earlier one takes the latest one's place
        for i in 0..u64::try_from(FUTURE_PARKED).unwrap() {
            assert!(q.park(100, 5, parked(10 + i, 101 + i % 20)));
        }
        assert!(!q.park(100, 5, parked(99, 121)));
        assert!(q.park(100, 5, parked(98, 101)));
        assert_eq!(q.held.len(), FUTURE_PARKED);
    }

    /// F-2026-20644 (geth-XDC skipped eth/100 peers in its at-tip check, so one eth/69 peer could end bulk
    /// sync early): the caught-up proof has no per-version filter. An announcement above our head from any
    /// peer, here an eth/100 one, clears it, so `eth_syncing` turns back to an object.
    #[tokio::test]
    async fn an_eth100_announcement_above_the_head_clears_the_caught_up_proof() {
        let mut f = apothem_follower("f20644", 0);
        let a = pid(1); // `connect` makes it an eth/100 peer
        connect(&mut f, a, 0);
        f.progress.confirmed.store(true, Ordering::Relaxed);
        // a block we already hold does not clear it
        let ours = xone_net::eth::BlockAnnounce {
            hash: f.core.head().1,
            number: f.core.head().0,
        };
        f.on_event(Event::Message {
            peer: a,
            msg: Message::NewBlockHashes(vec![ours]),
            held: Default::default(),
        })
        .await;
        assert!(f.progress.confirmed.load(Ordering::Relaxed));
        let ahead = xone_net::eth::BlockAnnounce {
            hash: B256::repeat_byte(0xab),
            number: f.core.head().0 + 1,
        };
        f.on_event(Event::Message {
            peer: a,
            msg: Message::NewBlockHashes(vec![ahead]),
            held: Default::default(),
        })
        .await;
        assert!(
            !f.progress.confirmed.load(Ordering::Relaxed),
            "an eth/100 peer ahead of us left the caught-up proof standing"
        );
    }

    /// A block dated one second ahead of our clock is not imported and not blamed, leaves no dump, is kept,
    /// and is imported once the clock reaches its time, without the peer being set aside at any point.
    #[tokio::test]
    async fn a_block_one_second_ahead_is_kept_and_imported_when_the_clock_arrives() {
        let mut f = apothem_follower("ahead-of-clock", 0);
        f.clock = test_clock;
        let a = pid(1);
        connect(&mut f, a, 1);
        let block = apothem_blocks(1).remove(0);
        let time = block.header.timestamp;
        let nb = xone_net::eth::NewBlock {
            block,
            td: alloy_primitives::U256::from(2),
        };
        TEST_CLOCK.store(time - 1, Ordering::Relaxed);
        f.on_new_block(a, Box::new(nb)).await;
        assert_eq!(f.core.head().0, 0);
        assert_eq!(f.future.held.len(), 1);
        assert!(f.banned.is_empty(), "the sender was set aside");
        assert!(
            !f.core.dir.join("invalid").exists(),
            "a block ahead of the clock was dumped"
        );
        // the clock has not reached it: it stays
        f.import_parked().await;
        assert_eq!(f.core.head().0, 0);
        assert_eq!(f.future.held.len(), 1);
        // the clock reaches it: imported, queue empty, nobody blamed
        TEST_CLOCK.store(time, Ordering::Relaxed);
        f.import_parked().await;
        assert_eq!(f.core.head().0, 1);
        assert!(f.future.held.is_empty());
        assert!(f.banned.is_empty(), "the sender was set aside");
        assert!(!f.core.dir.join("invalid").exists());
    }

    /// a peer with the top rank answers a linked run of forged headers from our head. The
    /// honest peers asked for its bodies hold none: they are only set aside for [`NOT_YET`], and once
    /// [`MAX_BODY_PEERS`] answers came back empty the batch is dropped and its supplier banned, so the
    /// header poll starts again. A run longer than any request is refused at once.
    #[tokio::test]
    async fn a_forged_header_run_bans_its_supplier_not_the_body_peers() {
        let mut f = apothem_follower("forged-run", 0);
        let genesis = f.core.hist.read().tip().header.clone();
        let gh = genesis.hash();
        let forger = pid(1);
        connect(&mut f, forger, u64::MAX);
        let mut run = vec![genesis.clone()];
        run.extend(chain(1, 50, gh, 9));
        f.on_headers(forger, gh, run).await;
        assert_eq!(f.batch.as_ref().map(|b| b.supplier), Some(forger));
        for (i, p) in (2..6).map(pid).enumerate() {
            connect(&mut f, p, 1);
            pending(&mut f, p, Stage::Bodies(0));
            f.on_bodies(p, vec![]).await;
            assert!(aside(&f, p) <= NOT_YET, "body peer {i} banned");
            assert_eq!(f.batch.is_none(), i + 1 == MAX_BODY_PEERS);
        }
        assert!(aside(&f, forger) > NOT_YET);

        // a run longer than any request
        let liar = pid(7);
        connect(&mut f, liar, 1);
        let mut long = vec![genesis];
        long.extend(chain(1, MAX_HEADERS_SERVE, gh, 9));
        f.on_headers(liar, gh, long).await;
        assert!(f.batch.is_none());
        assert!(aside(&f, liar) > NOT_YET);
    }

    // (round-2 review): empty answers of other peers (pruned, anchored) do not condemn a
    /// supplier that is still serving its own range: the batch and the supplier stay until its answer.
    #[tokio::test]
    async fn empty_answers_of_others_do_not_ban_a_serving_supplier() {
        let mut f = apothem_follower("serving-supplier", 0);
        let genesis = f.core.hist.read().tip().header.clone();
        let gh = genesis.hash();
        let s = pid(1);
        connect(&mut f, s, u64::MAX);
        let mut run = vec![genesis];
        run.extend(chain(1, 40, gh, 9));
        f.on_headers(s, gh, run).await;
        f.batch.as_mut().unwrap().take_run(s, 10);
        pending(&mut f, s, Stage::Bodies(0));
        for p in (2..2 + MAX_BODY_PEERS as u8).map(pid) {
            connect(&mut f, p, 1);
            pending(&mut f, p, Stage::Bodies(10));
            f.on_bodies(p, vec![]).await;
        }
        assert!(
            f.batch.is_some(),
            "the batch was dropped while its supplier served it"
        );
        assert_eq!(aside(&f, s), Duration::ZERO);
        // its own empty answer condemns it
        f.on_bodies(s, vec![]).await;
        assert!(f.batch.is_none());
        assert!(aside(&f, s) > NOT_YET);
    }

    // (round-2 review): an open by-hash ask for a block a vote named does not stop the header
    /// poll; the poll goes to another peer.
    #[tokio::test]
    async fn an_open_vote_ask_does_not_hold_the_header_poll() {
        let mut f = apothem_follower("vote-ask-poll", 1);
        let (voter, other) = (pid(1), pid(2));
        connect(&mut f, voter, u64::MAX);
        connect(&mut f, other, 1);
        pending(&mut f, voter, Stage::Headers(B256::repeat_byte(0x55)));
        assert_eq!(f.best(), Some(other));
        let before = f.next_id;
        f.kick();
        assert_eq!(
            f.next_id,
            before + 1,
            "no header poll while a vote ask was open"
        );
        // a poll from our head still holds it
        let head = f.core.head().1;
        pending(&mut f, other, Stage::Headers(head));
        f.kick();
        assert_eq!(f.next_id, before + 1);
    }

    /// a later [`NOT_YET`] does not shorten a [`BAN`], and a vote of a peer that
    /// is set aside does not make it the source of a sibling ask (it would hold the header poll for a
    /// request timeout on each vote).
    #[tokio::test]
    async fn a_banned_peer_keeps_its_ban_and_is_not_asked_for_the_sibling_it_votes_for() {
        let mut f = apothem_follower("ban-vote", 1);
        let p = pid(1);
        connect(&mut f, p, 1);
        f.ban(p, "test");
        f.set_aside(p, "test", NOT_YET);
        assert!(aside(&f, p) > NOT_YET);
        f.on_vote_block(Want {
            peer: p,
            hash: B256::repeat_byte(0x55),
            number: 1,
        });
        assert_eq!(f.next_id, 0, "a request was built for a banned peer");
    }

    /// the block a vote named is at our height but on another branch, and its peer answers
    /// it with the blocks above it. They do not extend our chain: no body batch, and no ban.
    #[tokio::test]
    async fn a_sibling_answer_off_our_chain_starts_no_batch() {
        let mut f = apothem_follower("sibling-off-chain", 0);
        let p = pid(1);
        connect(&mut f, p, 1);
        let mut answer = chain(0, 3, B256::repeat_byte(0x42), 5);
        let voted = answer[0].hash();
        f.on_headers(p, voted, std::mem::take(&mut answer)).await;
        assert!(f.batch.is_none());
        assert_eq!(aside(&f, p), Duration::ZERO);
    }

    /// a `NewBlock` import holds the follower; a body request that was open meanwhile is
    /// not timed out for that time on the next tick. The deadline moves by the import time only: a
    /// request of a silent peer still expires while fast `NewBlock` imports arrive (round-2 review).
    #[tokio::test]
    async fn an_import_extends_the_deadlines_of_open_requests() {
        let mut f = apothem_follower("deadlines", 0);
        let (a, b) = (pid(1), pid(2));
        connect(&mut f, a, 1);
        connect(&mut f, b, 1);
        pending(&mut f, b, Stage::Bodies(0));
        let past = Instant::now() - Duration::from_secs(1);
        f.inflights.get_mut(&b).unwrap().deadline = past;
        let block = apothem_blocks(1).remove(0);
        let nb = xone_net::eth::NewBlock {
            block,
            td: alloy_primitives::U256::from(2),
        };
        let before = Instant::now();
        f.on_new_block(a, Box::new(nb)).await;
        let took = before.elapsed();
        assert_eq!(f.core.head().0, 1);
        let d = f.inflights[&b].deadline;
        assert!(d > past, "the import time was not added");
        assert!(
            d <= past + took,
            "the deadline was reset, not moved by the import time"
        );
    }

    /// a peer answers only the first bodies of its longer branch, which end below our head. A
    /// short answer is no offence: the peer is set aside for [`NOT_YET`], not banned.
    #[tokio::test]
    async fn a_partial_branch_answer_is_not_an_offence() {
        let mut f = apothem_follower("partial-branch", 3);
        let p = pid(1);
        connect(&mut f, p, 1);
        let fork = f.core.hist.read().hash_at(1).unwrap();
        let branch = chain(2, 5, fork, 4);
        f.on_branch_bodies(p, branch, Vec::new(), Vec::new()).await;
        assert!(aside(&f, p) <= NOT_YET);
        assert_eq!(f.core.head().0, 3);
    }

    /// a branch deeper than one body answer: each answer that adds bodies asks the rest, and the
    /// branch is adopted once its bodies reach above our head.
    #[tokio::test]
    async fn a_branch_deeper_than_one_body_answer_is_adopted() {
        let mut f = apothem_follower("deep-branch", 3);
        let p = pid(1);
        connect(&mut f, p, 1);
        let body = |b: &xone_net::eth::Block| BlockBody {
            transactions: b.transactions.clone(),
            uncles: b.uncles.clone(),
            withdrawals: None,
        };
        let blocks = apothem_blocks(5);
        let branch: Vec<Header> = blocks[1..].iter().map(|b| b.header.clone()).collect();
        let first = vec![body(&blocks[1])];
        f.on_branch_bodies(p, branch.clone(), Vec::new(), first.clone())
            .await;
        assert_eq!(f.next_id, 1, "the rest of the branch was not asked");
        assert_eq!(aside(&f, p), Duration::ZERO);
        let rest: Vec<_> = blocks[2..].iter().map(body).collect();
        // not while a header batch of another peer imports on our chain
        f.batch = Some(BodyBatch::new(Vec::new(), pid(2)));
        f.on_branch_bodies(p, branch.clone(), first.clone(), rest.clone())
            .await;
        assert_eq!(f.core.head().0, 3);
        assert!(f.rested.contains_key(&p) && aside(&f, p) == Duration::ZERO);
        f.batch = None;
        f.on_branch_bodies(p, branch, first, rest).await;
        assert_eq!(f.core.head().0, 5, "the branch was not adopted");
    }

    /// two peers' fork searches open at once: the second branch, cut before the first was adopted, is adopted
    /// without dropping the blocks the first made ours; a branch whose start the first unwound only rests
    /// its peer; a body that does not match its header, or a branch over the byte cap, is refused.
    #[tokio::test]
    async fn branches_of_two_peers_adopt_one_after_the_other() {
        let mut f = apothem_follower("two-branches", 3);
        let (b, c, d) = (pid(1), pid(2), pid(3));
        for p in [b, c, d] {
            connect(&mut f, p, 1);
        }
        let blocks = apothem_blocks(6);
        let headers = |r: std::ops::Range<usize>| -> Vec<Header> {
            blocks[r].iter().map(|x| x.header.clone()).collect()
        };
        let bodies = |r: std::ops::Range<usize>| -> Vec<BlockBody> {
            blocks[r]
                .iter()
                .map(|x| BlockBody {
                    transactions: x.transactions.clone(),
                    uncles: x.uncles.clone(),
                    withdrawals: None,
                })
                .collect()
        };
        f.on_branch_bodies(b, headers(1..4), Vec::new(), bodies(1..4))
            .await;
        assert_eq!(f.core.head().0, 4);
        // a branch from a block that is no longer ours
        let mut stale = headers(4..6);
        stale[0].parent_hash = B256::repeat_byte(9);
        f.on_branch_bodies(d, stale, Vec::new(), bodies(4..6)).await;
        assert_eq!(f.core.head().0, 4);
        assert!(f.rested.contains_key(&d) && aside(&f, d) == Duration::ZERO);
        // c's branch was cut at block 1: blocks 2..=4 are ours now and are not dropped
        let cs: Vec<_> = blocks[1..5]
            .iter()
            .map(|x| (x.header.clone(), body_of(x)))
            .collect();
        assert_eq!(f.core.adopt(cs, now()).unwrap(), (0, 1));
        // a body that does not belong to its header
        let wrong = BlockBody {
            transactions: vec![],
            uncles: vec![blocks[0].header.clone()],
            withdrawals: None,
        };
        f.on_branch_bodies(c, headers(1..6), Vec::new(), vec![wrong])
            .await;
        assert!(aside(&f, c) > NOT_YET);
        // bodies over the byte cap are not held
        let big = BlockBody {
            transactions: blocks[5].transactions.clone(),
            uncles: vec![blocks[0].header.clone(); BRANCH_BYTES / 500],
            withdrawals: None,
        };
        let mut hs = headers(5..6);
        hs[0].uncle_hash = keccak256(alloy_rlp::encode(&big.uncles));
        f.on_branch_bodies(d, hs, Vec::new(), vec![big]).await;
        assert!(aside(&f, d) > Duration::ZERO && aside(&f, d) <= NOT_YET);
    }

    /// The byte cap is one budget for the branches of all peers. A body under the cap alone is
    /// not held while another peer's open branch already holds most of it.
    #[tokio::test]
    async fn branches_of_all_peers_share_one_byte_budget() {
        let mut f = apothem_follower("branch-budget", 2);
        let (b, c) = (pid(1), pid(2));
        for p in [b, c] {
            connect(&mut f, p, 1);
        }
        let blocks = apothem_blocks(4);
        let half = |i: usize| {
            let body = BlockBody {
                transactions: blocks[i].transactions.clone(),
                uncles: vec![blocks[0].header.clone(); BRANCH_BYTES / 2 / 500],
                withdrawals: None,
            };
            let mut h = blocks[i].header.clone();
            h.uncle_hash = keccak256(alloy_rlp::encode(&body.uncles));
            (h, body)
        };
        let (hb, bb) = half(1);
        let (hc, bc) = half(2);
        assert!(Follower::body_bytes(std::slice::from_ref(&bc)) < BRANCH_BYTES);
        pending(
            &mut f,
            b,
            Stage::Branch(vec![hb, blocks[2].header.clone()], vec![bb]),
        );
        f.on_branch_bodies(c, vec![hc, blocks[3].header.clone()], Vec::new(), vec![bc])
            .await;
        assert!(aside(&f, c) > Duration::ZERO && aside(&f, c) <= NOT_YET);
    }

    /// a peer's open fork search (its pages or its branch bodies) does not hold the header poll: another
    /// peer is polled from our head.
    #[tokio::test]
    async fn an_open_fork_search_does_not_hold_the_header_poll() {
        let mut f = apothem_follower("fork-poll", 1);
        let (forker, other) = (pid(1), pid(2));
        connect(&mut f, forker, u64::MAX);
        connect(&mut f, other, 1);
        pending(&mut f, forker, Stage::Fork(Vec::new()));
        f.kick();
        assert_eq!(f.next_id, 1, "no header poll while a fork search was open");
        pending(&mut f, forker, Stage::Branch(Vec::new(), Vec::new()));
        f.kick();
        assert_eq!(f.next_id, 2, "no header poll while a branch was fetched");
    }

    /// the fork search asks one page from our committed block. A page that is all ours and ends
    /// at our head is the "not yet" case and asks nothing. A run that does not pass our head (all ours, or a
    /// fork that ends at our head) is joined with the next page, asked from its last header, until the branch
    /// passes our head; a next page that does not start with that header (a peer that reorged between the pages)
    /// only rests the peer.
    #[tokio::test]
    async fn a_fork_page_below_our_head_asks_the_next_page() {
        let mut f = apothem_follower("fork-page", 4);
        let p = pid(1);
        connect(&mut f, p, 1);
        let ours = |f: &Follower, n: std::ops::RangeInclusive<u64>| -> Vec<Header> {
            let h = f.core.hist.read();
            n.map(|i| h.header_at(i).unwrap().into_owned()).collect()
        };
        let to_head = ours(&f, 0..=4);
        f.on_fork_headers(p, to_head);
        assert_eq!(f.next_id, 0);
        // that answer only rested the peer; it is still asked
        assert!(f.rested.contains_key(&p) && aside(&f, p) == Duration::ZERO);
        // all ours, below our head: the next page
        let page = ours(&f, 0..=2);
        f.on_fork_headers(p, page.clone());
        assert_eq!(f.next_id, 1, "no next page was asked");
        // (the test peer has no connection, so the open request is set by hand)
        pending(&mut f, p, Stage::Fork(page.clone()));
        // a fork that ends at our head: the next page from the fork's last header
        let mut second = ours(&f, 2..=3);
        let fork = chain(4, 2, second[1].hash(), 9);
        second.push(fork[0].clone());
        f.on_fork_headers(p, second.clone());
        assert_eq!(
            f.next_id, 2,
            "a fork that ends at our head was not followed"
        );
        let mut joined = page.clone();
        joined.extend(second.into_iter().skip(1));
        pending(&mut f, p, Stage::Fork(joined.clone()));
        // the branch passes our head: its bodies are asked
        f.on_fork_headers(p, fork);
        assert_eq!(f.next_id, 3, "the joined branch was not fetched");
        assert_eq!(aside(&f, p), Duration::ZERO);
        // a next page that does not start with the last joined header: the peer reorged between the pages (it
        // held a sibling of our head and took our head). Only rested, the search starts again on the next poll
        let mut sibling = ours(&f, 0..=3);
        sibling.push(chain(4, 1, sibling[3].hash(), 7).remove(0));
        pending(&mut f, p, Stage::Fork(sibling));
        f.on_fork_headers(p, ours(&f, 4..=4));
        assert_eq!(f.next_id, 3, "a page from another block was followed");
        assert!(!f.inflights.contains_key(&p));
        assert!(f.rested.contains_key(&p) && aside(&f, p) == Duration::ZERO);
        pending(&mut f, p, Stage::Fork(page));
        f.on_fork_headers(p, ours(&f, 1..=3));
        assert_eq!(f.next_id, 3);
        assert_eq!(aside(&f, p), Duration::ZERO);
    }

    /// /148: claims raise `highest` (eth_syncing) but never the producer gate.
    #[test]
    fn claims_do_not_close_the_producer_gate() {
        let p = Progress::default();
        p.highest
            .store(100 + MAX_CORROBORATED_AHEAD, Ordering::Relaxed);
        p.proven.store(100, Ordering::Relaxed);
        assert!(!p.ahead_of(100));
        p.proven.store(101, Ordering::Relaxed);
        assert!(p.ahead_of(100));
    }

    /// a highest-rank peer that advertises an unknown head and answers the fork request with our
    /// own chain proves nothing; it is only rested so `best()` reaches the next peer. A bad answer is banned.
    #[test]
    fn a_fork_answer_of_our_own_chain_is_only_lag() {
        let ours = chain(100, 4, B256::repeat_byte(7), 0);
        let lookup = |n: u64| ours.iter().find(|h| h.number == n).map(Header::hash);
        let echo = branch_start(&ours, lookup, 103).unwrap_err();
        assert_eq!(echo, "no branch: every header is ours");
        assert!(fork_lag(echo));
        let mut sibling = ours[..3].to_vec();
        sibling.extend(chain(103, 1, ours[2].hash(), 2));
        let side = branch_start(&sibling, lookup, 103).unwrap_err();
        assert_eq!(side, "the branch does not end above our head");
        assert!(fork_lag(side));
        let foreign = chain(100, 6, B256::repeat_byte(9), 3);
        assert!(!fork_lag(branch_start(&foreign, lookup, 103).unwrap_err()));
    }

    /// A follower on a fresh Hoodi core (head = genesis) with no connections: every send fails, so the tests
    /// drive the handlers directly and read the state they leave.
    fn follower(tag: &str) -> Follower {
        let net = xone_chainspec::EthereumNetwork::Hoodi;
        let dir = std::env::temp_dir().join(format!("xone-follower-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let core = Arc::new(
            Core::open(
                net.spec().unwrap(),
                &net.genesis().unwrap(),
                &dir.join("xone"),
                0,
            )
            .unwrap(),
        );
        let pool = Arc::new(PoolShared::new(core.clone()).unwrap());
        let key = secp256k1::SecretKey::from_secret_bytes([4u8; 32]).unwrap();
        let peers = Peers::new(xone_net::peers::Config::new("t", 1, B256::ZERO), key).0;
        Follower {
            snap: mpsc::channel(1).0,
            core,
            peers,
            pool,
            progress: Arc::new(Progress::default()),
            known: HashMap::new(),
            banned: HashMap::new(),
            rested: HashMap::new(),
            started: Instant::now(),
            bad_txs: HashMap::new(),
            next_id: 0,
            pending_cells: HashSet::new(),
            avail: super::super::custody::Availability::default(),
            ann: Announced::default(),
            blob_sidecars: BlobSidecars::default(),
            #[cfg(feature = "pq-devnet")]
            pq: None,
            #[cfg(feature = "pq-devnet")]
            epoch_prover: None,
            #[cfg(feature = "pq-devnet")]
            epoch_attestation_signer: None,
            #[cfg(feature = "pq-devnet")]
            epoch_attestations: std::collections::BTreeMap::new(),
            #[cfg(feature = "pq-devnet")]
            epoch_attested: std::collections::BTreeSet::new(),
            #[cfg(feature = "pq-devnet")]
            epoch_proved_or_queued: std::collections::BTreeSet::new(),
            pending_cell_replies: PendingCellReplies::default(),
            tx_reqs: TxRequests::default(),
            inflights: HashMap::new(),
            batch: None,
            bft: None,
            gate: Default::default(),
            stop_at: None,
            halt: Default::default(),
            txs: TxIntake::default(),
            ingress: Default::default(),
            wants: BlockWants::default(),
            mark: Mark::default(),
            bft_dropped: 0,
            bft_ahead: 0,
            bft_rate: BftRate::default(),
            deferred: Vec::new(),
            future: FutureQueue::default(),
            clock: now,
        }
    }

    fn meet(f: &mut Follower, p: PeerId, rank: u64) {
        let peer = Peer {
            version: 100,
            rank,
            head: B256::repeat_byte(0xee),
            cap: PeerCap::default(),
        };
        f.known.insert(p, peer);
    }

    // review: a fork echo only rests its sender. Its deferred sibling want, its claims and its
    /// place as the last resort of `best()` stay; a bad fork answer is still a ban.
    #[test]
    fn a_fork_echo_rests_the_peer_and_keeps_its_wants() {
        let mut f = follower("echo");
        let (a, b) = (pid(1), pid(2));
        meet(&mut f, a, 10);
        meet(&mut f, b, 5);
        f.mark_claim(a, 7);
        let want = Want {
            peer: a,
            hash: B256::repeat_byte(0x55),
            number: 1,
        };
        f.deferred.push(want);
        let genesis = f.core.hist.read().tip().header.clone();
        f.on_fork_headers(a, vec![genesis]);
        assert!(f.banned.is_empty(), "lag is not a ban");
        assert_eq!(
            f.best(),
            Some(b),
            "the echoing top peer is polled after the others"
        );
        assert_eq!(f.mark.claims.get(&a), Some(&7), "lag keeps the claims");
        assert_eq!(
            f.take_deferred().map(|w| w.peer),
            Some(a),
            "the sibling want survives"
        );
        // the only peer left is still polled every tick
        f.known.remove(&b);
        assert_eq!(f.best(), Some(a));
        // a fork answer that is not ours at all is a ban
        f.on_fork_headers(a, chain(0, 3, B256::repeat_byte(9), 3));
        assert!(f.banned.contains_key(&a));
        assert_eq!(f.best(), None);
    }

    // review: a linked header run raises `proven` (not the monotonic `verified`), and the live batch
    /// keeps it raised after its header peer leaves, until the batch ends.
    #[test]
    fn a_live_batch_holds_proven_after_its_header_peer_leaves() {
        let mut f = follower("batch");
        let a = pid(1);
        meet(&mut f, a, 10);
        let genesis = f.core.hist.read().tip().header.clone();
        let mut run = vec![genesis.clone()];
        run.extend(chain(1, 5, genesis.hash(), 1));
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f.on_headers(a, genesis.hash(), run));
        assert!(f.batch.is_some());
        assert_eq!(f.mark.verified, 0, "linkage is not a seal check");
        assert_eq!(f.progress.proven.load(Ordering::Relaxed), 5);
        f.ban(a, "body timeout");
        assert_eq!(
            f.progress.proven.load(Ordering::Relaxed),
            5,
            "the batch is still live"
        );
        f.batch = None;
        f.publish_mark();
        assert_eq!(f.progress.proven.load(Ordering::Relaxed), 0);
    }

    /// One step of a peer script for [`peer_scripts_never_steer_the_producer_gate`].
    #[derive(Debug, Clone)]
    enum Step {
        /// an announcement (NewBlockHashes, NewBlock, BlockRangeUpdate, a vote): any number
        Claim(u8, u64),
        /// the top of a linked header run the peer served
        Linked(u8, u64),
        /// a block we imported
        Verified(u64),
        /// a live body batch with this many headers above genesis
        Batch(u8, u64),
        /// the batch ends (all bodies in, or abandoned)
        EndBatch,
        /// the peer is banned or set aside
        Ban(u8),
    }

    fn step() -> impl proptest::strategy::Strategy<Value = Step> {
        use proptest::prelude::*;
        let peer = 0u8..4;
        let n = prop_oneof![
            0u64..64,
            (MAX_AHEAD - 2)..(MAX_AHEAD + 2),
            (MAX_CORROBORATED_AHEAD - 2)..(MAX_CORROBORATED_AHEAD + 2),
            Just(u64::MAX),
            any::<u64>(),
        ];
        prop_oneof![
            4 => (peer.clone(), n).prop_map(|(p, n)| Step::Claim(p, n)),
            2 => (peer.clone(), 0u64..64).prop_map(|(p, n)| Step::Linked(p, n)),
            1 => (0u64..64).prop_map(Step::Verified),
            1 => (peer.clone(), 1u64..24).prop_map(|(p, n)| Step::Batch(p, n)),
            1 => Just(Step::EndBatch),
            2 => peer.prop_map(Step::Ban),
        ]
    }

    /// P7: whatever peers announce, the producer's gate (`proven`, [`Progress::ahead_of`]) moves only with
    /// headers: our imports, a linked run while its peer stays, and a live batch until it ends, even after its
    /// header peer leaves. `highest` (eth_syncing) may carry claims, but one peer stays within
    /// `head + MAX_AHEAD`, any number of peers within `head + MAX_CORROBORATED_AHEAD`, and a banned peer's
    /// claims leave with it.
    #[test]
    fn peer_scripts_never_steer_the_producer_gate() {
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(follower("p7"));
        let head = f.borrow().core.head().0;
        let mut runner = TestRunner::new(Config::with_cases(1_000));
        runner
            .run(&proptest::collection::vec(step(), 1..40), |script| {
                let f = &mut *f.borrow_mut();
                f.mark = Mark::default();
                f.batch = None;
                f.banned.clear();
                f.publish_mark();
                // the model: what headers prove, per live peer
                let mut verified = 0u64;
                let mut linked: HashMap<PeerId, u64> = HashMap::new();
                let mut claimed: HashSet<PeerId> = HashSet::new();
                let mut batch = 0u64;
                for s in script {
                    match s {
                        Step::Claim(p, n) => {
                            f.mark_claim(pid(p + 1), n);
                            claimed.insert(pid(p + 1));
                        }
                        Step::Linked(p, n) => {
                            f.mark_linked(pid(p + 1), n);
                            let l = linked.entry(pid(p + 1)).or_default();
                            *l = (*l).max(n);
                        }
                        Step::Verified(n) => {
                            f.mark_verified(n);
                            verified = verified.max(n);
                        }
                        Step::Batch(p, n) => {
                            f.batch = Some(BodyBatch::new(chain(1, n, B256::ZERO, 0), pid(p + 1)));
                            f.publish_mark();
                            batch = n;
                        }
                        Step::EndBatch => {
                            f.batch = None;
                            f.publish_mark();
                            batch = 0;
                        }
                        Step::Ban(p) => {
                            f.ban(pid(p + 1), "p7 script");
                            linked.remove(&pid(p + 1));
                            claimed.remove(&pid(p + 1));
                        }
                    }
                    let proven = linked.values().copied().fold(verified.max(batch), u64::max);
                    let got = f.progress.proven.load(Ordering::Relaxed);
                    proptest::prop_assert_eq!(got, proven, "proven follows headers only");
                    proptest::prop_assert_eq!(f.progress.ahead_of(head), proven > head);
                    let highest = f.progress.highest.load(Ordering::Relaxed);
                    proptest::prop_assert!(highest >= proven);
                    let bound = match claimed.len() {
                        0 => proven,
                        1 => proven.max(head + MAX_AHEAD),
                        _ => proven.max(head + MAX_CORROBORATED_AHEAD),
                    };
                    proptest::prop_assert!(highest <= bound, "highest {highest} over {bound}");
                }
                Ok(())
            })
            .unwrap();
    }

    /// P7: bans never shorten and do expire. Over any mix of bans, short set-asides, rests and
    /// expiries, a peer's set-aside end only moves later until it expires, `best()` never picks a peer that is
    /// still set aside, and it picks someone whenever a known peer is free.
    #[test]
    fn bans_never_shorten_and_expire() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(follower("p7-bans"));
        let mut runner = TestRunner::new(Config::with_cases(1_000));
        let op = (0u8..4, 0u8..4);
        runner
            .run(&proptest::collection::vec(op, 1..40), |script| {
                let f = &mut *f.borrow_mut();
                f.banned.clear();
                f.rested.clear();
                f.known.clear();
                for i in 0..4u8 {
                    meet(f, pid(i + 1), u64::from(i));
                }
                for (p, what) in script {
                    let p = pid(p + 1);
                    let before = f.banned.get(&p).copied();
                    match what {
                        0 => f.ban(p, "p7 ban"),
                        1 => f.set_aside(p, "p7 lag", NOT_YET),
                        2 => f.rest(p),
                        _ => {
                            // the set-aside runs out
                            if let Some(t) = f.banned.get_mut(&p) {
                                *t = Instant::now() - Duration::from_millis(1);
                            }
                            continue_check(f)?;
                            continue;
                        }
                    }
                    if let (Some(b), Some(a)) = (before, f.banned.get(&p)) {
                        prop_assert!(*a >= b, "a set-aside never ends sooner");
                    }
                    continue_check(f)?;
                }
                Ok(())
            })
            .unwrap();

        fn continue_check(f: &Follower) -> Result<(), proptest::test_runner::TestCaseError> {
            let now = Instant::now();
            let free: Vec<PeerId> = f
                .known
                .keys()
                .filter(|id| f.banned.get(*id).is_none_or(|u| *u <= now))
                .copied()
                .collect();
            match f.best() {
                Some(b) => {
                    proptest::prop_assert!(free.contains(&b), "best() picked a peer set aside")
                }
                None => proptest::prop_assert!(free.is_empty(), "a free peer is never skipped"),
            }
            // a peer set aside to be polled last (an echo) never beats one that is not
            let fresh = |id: &PeerId| f.rested.get(id).is_none_or(|u| *u <= now);
            if let Some(b) = f.best() {
                proptest::prop_assert!(
                    fresh(&b) || !free.iter().any(fresh),
                    "best() picked a rested peer over a fresh one"
                );
            }
            Ok(())
        }
    }

    /// P7: over any script of bans, expiries and asks, `ask` builds no request for a
    /// peer that is still set aside, and builds exactly one for a free peer with none open.
    #[test]
    fn an_ask_never_goes_to_a_peer_that_is_set_aside() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(apothem_follower("p7-ask", 0));
        let mut runner = TestRunner::new(Config::with_cases(300));
        runner
            .run(
                &proptest::collection::vec((0u8..3, 0u8..3), 1..30),
                |script| {
                    let f = &mut *f.borrow_mut();
                    f.banned.clear();
                    f.inflights.clear();
                    for (p, what) in script {
                        let p = pid(p + 1);
                        connect(f, p, 1);
                        match what {
                            0 => f.ban(p, "p7 ask"),
                            1 => {
                                if let Some(t) = f.banned.get_mut(&p) {
                                    *t = Instant::now() - Duration::from_millis(1);
                                }
                            }
                            _ => {
                                let set_aside =
                                    f.banned.get(&p).is_some_and(|t| *t > Instant::now());
                                let open = f.inflights.contains_key(&p);
                                let before = f.next_id;
                                f.ask(
                                    p,
                                    Origin::Hash(B256::repeat_byte(7)),
                                    Stage::Headers(B256::ZERO),
                                );
                                let built = f.next_id - before;
                                prop_assert_eq!(
                                    built,
                                    u64::from(!set_aside && !open),
                                    "ask built {} requests",
                                    built
                                );
                            }
                        }
                    }
                    Ok(())
                },
            )
            .unwrap();
    }

    /// P7: the header poll waits for a body request, a sibling request and a poll from a block
    /// we hold, and for nothing else: not for a by-hash ask of an unknown block, a fork search or its branch
    /// bodies. Whatever mix is open, `kick` polls exactly when none of the first three is.
    #[test]
    fn the_header_poll_waits_only_for_the_requests_that_hold_it() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(apothem_follower("p7-poll", 1));
        let mut runner = TestRunner::new(Config::with_cases(300));
        runner
            .run(&proptest::collection::vec(0u8..7, 0..4), |open| {
                let f = &mut *f.borrow_mut();
                f.banned.clear();
                f.rested.clear();
                f.inflights.clear();
                f.deferred.clear();
                let head = f.core.head().1;
                let mut held = false;
                for (i, k) in open.into_iter().enumerate() {
                    let p = pid(i as u8 + 1);
                    connect(f, p, 1);
                    let stage = match k {
                        0 => Stage::Headers(B256::repeat_byte(0x55)),
                        1 => Stage::Headers(head),
                        2 => Stage::Headers(f.core.hist.read().hash_at(0).unwrap()),
                        3 => Stage::Fork(Vec::new()),
                        4 => Stage::Branch(Vec::new(), Vec::new()),
                        5 => Stage::Bodies(0),
                        _ => Stage::Sibling(Box::default()),
                    };
                    held |= matches!(k, 1 | 2 | 5 | 6);
                    pending(f, p, stage);
                }
                let free = pid(9);
                connect(f, free, 1);
                let before = f.next_id;
                f.kick();
                prop_assert_eq!(f.next_id - before, u64::from(!held), "held {}", held);
                Ok(())
            })
            .unwrap();
    }

    /// P7: a fork page that does not start with the last header joined so far (a peer
    /// that reorged between the pages), or adds nothing to it, asks nothing and is no offence: the peer is
    /// rested, never set aside, whatever the pages are.
    #[test]
    fn a_fork_page_off_the_joined_run_only_rests_the_peer() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(apothem_follower("p7-fork", 4));
        let mut runner = TestRunner::new(Config::with_cases(300));
        runner
            .run(
                &(0u64..4, 0u64..5, 0u64..5, any::<u8>()),
                |(k, a, b, salt)| {
                    let f = &mut *f.borrow_mut();
                    f.banned.clear();
                    f.rested.clear();
                    f.inflights.clear();
                    let p = pid(1);
                    connect(f, p, 1);
                    let ours = |lo: u64, hi: u64| -> Vec<Header> {
                        let h = f.core.hist.read();
                        (lo..=hi)
                            .map(|i| h.header_at(i).unwrap().into_owned())
                            .collect()
                    };
                    let joined = ours(0, k);
                    let page = if salt % 2 == 0 {
                        let (lo, hi) = (a.min(b), a.max(b));
                        ours(lo, hi)
                    } else {
                        // a sibling run: its first header is not ours
                        chain(a, b + 1, B256::repeat_byte(salt), salt)
                    };
                    let links = page.first().map(Header::hash)
                        == Some(joined[joined.len() - 1].hash())
                        && page.len() >= 2;
                    pending(f, p, Stage::Fork(joined));
                    let before = f.next_id;
                    f.on_fork_headers(p, page);
                    if !links {
                        prop_assert_eq!(f.next_id, before, "a page off the run was followed");
                        prop_assert_eq!(
                            aside(f, p),
                            Duration::ZERO,
                            "an honest reorg was set aside"
                        );
                        prop_assert!(f.rested.contains_key(&p));
                    }
                    Ok(())
                },
            )
            .unwrap();
    }

    /// P7: a peer of any rank serves a linked run of forged headers of any length, and any
    /// number of honest peers answer the body asks empty. A run longer than a request is refused and its
    /// supplier set aside at once. A shorter run starts a batch; the honest peers are only rested
    /// ([`NOT_YET`]), the batch goes after [`MAX_BODY_PEERS`] empty answers and then the supplier, and no
    /// earlier.
    #[test]
    fn one_forged_header_run_wedges_no_batch_and_blames_no_honest_peer() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let f = std::cell::RefCell::new(apothem_follower("p7-forged", 0));
        let mut runner = TestRunner::new(Config::with_cases(200));
        runner
            .run(
                &(
                    prop_oneof![1u64..20, (MAX_HEADERS_SERVE - 3)..(MAX_HEADERS_SERVE + 2)],
                    0usize..(2 * MAX_BODY_PEERS),
                ),
                |(n, honest)| {
                    let f = &mut *f.borrow_mut();
                    f.banned.clear();
                    f.rested.clear();
                    f.inflights.clear();
                    f.known.clear();
                    f.batch = None;
                    let genesis = f.core.hist.read().tip().header.clone();
                    let gh = genesis.hash();
                    let forger = pid(1);
                    connect(f, forger, u64::MAX);
                    let mut run = vec![genesis];
                    run.extend(chain(1, n, gh, 9));
                    let too_long = run.len() as u64 > MAX_HEADERS_SERVE;
                    rt.block_on(f.on_headers(forger, gh, run));
                    if too_long {
                        prop_assert!(f.batch.is_none());
                        prop_assert!(aside(f, forger) > NOT_YET);
                        return Ok(());
                    }
                    prop_assert_eq!(f.batch.as_ref().map(|b| b.supplier), Some(forger));
                    for i in 0..honest {
                        let p = pid(2 + i as u8);
                        connect(f, p, 1);
                        pending(f, p, Stage::Bodies(0));
                        rt.block_on(f.on_bodies(p, vec![]));
                        prop_assert!(aside(f, p) <= NOT_YET, "honest peer {} was banned", i);
                        prop_assert_eq!(f.batch.is_none(), i + 1 >= MAX_BODY_PEERS);
                    }
                    prop_assert_eq!(aside(f, forger) > NOT_YET, honest >= MAX_BODY_PEERS);
                    Ok(())
                },
            )
            .unwrap();
    }

    /// P7: over any script of job asks and job ends of up to three peers, `try_spawn` admits a
    /// job exactly when its peer holds fewer than [`SERVE_PER_PEER`] jobs, so no peer holds more and a flood
    /// of one peer leaves the others served.
    #[test]
    fn a_peer_never_holds_more_than_its_share_of_serving_jobs() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut runner = TestRunner::new(Config::with_cases(200));
        runner
            .run(
                &proptest::collection::vec((0u8..3, 0u8..4), 1..80),
                |script| {
                    rt.block_on(async {
                        let mut jobs = ServeJobs::new(SERVING + SERVE_QUEUE);
                        let mut held: HashMap<u8, Vec<tokio::sync::oneshot::Sender<()>>> =
                            HashMap::new();
                        for (p, what) in script {
                            let ask = what != 0;
                            let mine = held.entry(p).or_default();
                            if ask {
                                let (tx, rx) = tokio::sync::oneshot::channel::<()>();
                                let before = mine.len();
                                let ok = jobs.try_spawn(pid(p), || async move {
                                    let _ = rx.await;
                                });
                                prop_assert_eq!(
                                    ok,
                                    before < SERVE_PER_PEER,
                                    "peer {} holds {}",
                                    p,
                                    before
                                );
                                if ok {
                                    mine.push(tx);
                                }
                            } else if let Some(tx) = mine.pop() {
                                let _ = tx.send(());
                                for _ in 0..4 {
                                    tokio::task::yield_now().await;
                                }
                            }
                        }
                        Ok(())
                    })
                },
            )
            .unwrap();
    }

    /// P7: a peer's branch that leaves our chain at any block and passes our head, served in
    /// pages of any size, is followed page by page until its bodies are asked: every page asks the next
    /// request and no page sets the peer aside, however deep the fork is below the page size.
    #[test]
    fn a_branch_deeper_than_a_page_is_followed_to_its_bodies() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(apothem_follower("p7-deep-fork", 4));
        let mut runner = TestRunner::new(Config::with_cases(300));
        runner
            .run(&(0u64..4, 2usize..6, any::<u8>()), |(k, page, salt)| {
                let f = &mut *f.borrow_mut();
                f.banned.clear();
                f.rested.clear();
                f.inflights.clear();
                let p = pid(1);
                connect(f, p, 1);
                let (head, mut theirs) = {
                    let h = f.core.hist.read();
                    let ours: Vec<Header> = (0..=k)
                        .map(|i| h.header_at(i).unwrap().into_owned())
                        .collect();
                    (h.tip().header.number, ours)
                };
                // the fork leaves our block `k` and ends two blocks above our head
                let tip = theirs[theirs.len() - 1].hash();
                theirs.extend(chain(k + 1, head + 2 - k, tip, salt | 1));
                let mut joined: Vec<Header> = Vec::new();
                let mut at = 0usize;
                loop {
                    let end = (at + page).min(theirs.len());
                    let before = f.next_id;
                    if joined.is_empty() {
                        f.on_fork_headers(p, theirs[at..end].to_vec());
                        joined = theirs[at..end].to_vec();
                    } else {
                        pending(f, p, Stage::Fork(joined.clone()));
                        f.on_fork_headers(p, theirs[at..end].to_vec());
                        joined.extend(theirs[at + 1..end].iter().cloned());
                    }
                    prop_assert_eq!(
                        f.next_id,
                        before + 1,
                        "page ending at {} asked nothing",
                        end
                    );
                    prop_assert_eq!(aside(f, p), Duration::ZERO);
                    if joined[joined.len() - 1].number > head {
                        return Ok(());
                    }
                    at = end - 1;
                }
            })
            .unwrap();
    }

    /// P7: a branch whose first header fails its rules is refused before any of our blocks
    /// is unwound. Over any fork point and any change of the first header, the head, every canonical hash
    /// and the pool's touched set (an unwind resets it) are as they were.
    #[test]
    fn a_branch_with_a_bad_first_header_leaves_our_chain_alone() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(apothem_follower("p7-adopt", 4));
        let blocks = apothem_blocks(4);
        let mut runner = TestRunner::new(Config::with_cases(60));
        runner
            .run(&(0usize..3, 0u8..4, 1u64..200), |(k, field, d)| {
                let f = &mut *f.borrow_mut();
                // block k + 2 on block k + 1: a sibling of block k + 2 that is not ours
                let (b, parent) = (&blocks[k + 1], &blocks[k]);
                let mut forged = b.header.clone();
                match field {
                    0 => forged.timestamp += d,
                    1 => forged.gas_limit += d,
                    2 => forged.coinbase = alloy_primitives::Address::repeat_byte(d as u8),
                    _ => forged.mix_digest = B256::repeat_byte(d as u8),
                }
                prop_assert_eq!(forged.parent_hash, parent.header.hash());
                // linked children up to a block above our head, so the branch is long enough to be tried
                let mut run = vec![(forged.clone(), body_of(b))];
                while run[run.len() - 1].0.number <= 4 {
                    let last = &run[run.len() - 1].0;
                    let mut child = last.clone();
                    child.number += 1;
                    child.parent_hash = last.hash();
                    run.push((child, body_of(b)));
                }
                let before: Vec<_> = {
                    let h = f.core.hist.read();
                    (0..=4).map(|i| h.hash_at(i)).collect()
                };
                let head = f.core.head();
                let _ = f.core.take_touched();
                let r = f.core.adopt(run, now());
                prop_assert!(r.is_err(), "a forged first header was adopted");
                prop_assert_eq!(f.core.head(), head);
                let after: Vec<_> = {
                    let h = f.core.hist.read();
                    (0..=4).map(|i| h.hash_at(i)).collect()
                };
                prop_assert_eq!(after, before, "our blocks were unwound");
                prop_assert!(
                    f.core.take_touched().is_some(),
                    "our blocks were unwound for a bad first header: {r:?}"
                );
                Ok(())
            })
            .unwrap();
    }

    /// P7: over any script of parks and clock ticks, the future queue hands a block out at most
    /// once and only when its time has come above the head, and a block it kept is handed out, never lost, once
    /// the clock reaches it (the queue is not full here; the bound is the example test's).
    #[test]
    fn the_future_queue_keeps_what_it_accepts_and_hands_it_out_once() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let mut runner = TestRunner::new(Config::with_cases(1_000));
        runner
            .run(
                &proptest::collection::vec((0u64..8, 90u64..140, any::<bool>()), 1..30),
                |script| {
                    let (head, mut now) = (5u64, 100u64);
                    let mut q = FutureQueue::default();
                    let mut kept: HashSet<(u64, u64)> = HashSet::new();
                    let mut out: HashSet<(u64, u64)> = HashSet::new();
                    for (n, t, tick) in script {
                        if tick {
                            now += t % 7;
                            for p in q.take_due(now, head) {
                                let k = (p.header.number, p.header.timestamp);
                                prop_assert!(k.1 <= now && k.0 > head);
                                prop_assert!(out.insert(k), "block {:?} handed out twice", k);
                                prop_assert!(kept.remove(&k), "block {:?} was never kept", k);
                            }
                        } else if q.park(now, head, parked(head + 1 + n, t)) {
                            prop_assert!(t <= now + FUTURE_WINDOW);
                            kept.insert((head + 1 + n, t));
                            out.remove(&(head + 1 + n, t));
                        }
                    }
                    for p in q.take_due(u64::MAX, head) {
                        prop_assert!(kept.remove(&(p.header.number, p.header.timestamp)));
                    }
                    prop_assert!(kept.is_empty(), "kept blocks were lost: {:?}", kept);
                    Ok(())
                },
            )
            .unwrap();
    }

    /// P7: whatever the open deadlines are, an import of any length moves every one of them
    /// by that length and by no more: no request is timed out for the time our import took, and none is
    /// reset to a full timeout (a silent peer's request would then stay open for ever).
    #[test]
    fn an_import_moves_every_open_deadline_by_its_own_length() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let f = std::cell::RefCell::new(apothem_follower("p7-deadline", 0));
        let mut runner = TestRunner::new(Config::with_cases(300));
        runner
            .run(
                &(proptest::collection::vec(0u64..20_000, 0..5), 0u64..30_000),
                |(offsets, import_ms)| {
                    let f = &mut *f.borrow_mut();
                    f.inflights.clear();
                    let base = Instant::now();
                    for (i, o) in offsets.iter().enumerate() {
                        let p = pid(i as u8 + 1);
                        pending(f, p, Stage::Bodies(0));
                        f.inflights.get_mut(&p).unwrap().deadline =
                            base + Duration::from_millis(*o);
                    }
                    let took = Duration::from_millis(import_ms);
                    f.extend_deadlines(Instant::now() - took);
                    for (i, o) in offsets.iter().enumerate() {
                        let moved = f.inflights[&pid(i as u8 + 1)].deadline
                            - (base + Duration::from_millis(*o));
                        prop_assert!(moved >= took, "moved {moved:?} for an import of {took:?}");
                        prop_assert!(
                            moved < took + Duration::from_secs(2),
                            "moved {moved:?} for an import of {took:?}"
                        );
                    }
                    Ok(())
                },
            )
            .unwrap();
    }

    /// P7: a delivery the pool refuses, of any bytes, takes no first-sender slot, and the
    /// refusal is counted against its sender.
    #[test]
    fn junk_deliveries_never_take_a_first_sender_slot() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let dir = std::env::temp_dir().join(format!("xone-node-p7-junk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let net = xone_chainspec::Network::Apothem;
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        let f = std::cell::RefCell::new(Follower::for_test(core));
        let g = Arc::new(super::super::txgossip::TxGossip::new(
            f.borrow().peers.clone(),
            pid(9),
        ));
        {
            let mut f = f.borrow_mut();
            f.pool.set_gossip(g.clone());
            f.txs.open();
        }
        let mut runner = TestRunner::new(Config::with_cases(300));
        runner
            .run(
                &proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..40), 1..4),
                |junk| {
                    let f = &mut *f.borrow_mut();
                    f.bad_txs.clear();
                    let raws: Vec<Raw> = junk.iter().map(|b| Raw(Bytes::from(b.clone()))).collect();
                    f.on_txs(pid(1), &raws);
                    for r in &raws {
                        prop_assert_eq!(g.first_sender(&keccak256(&r.0)), None);
                    }
                    Ok(())
                },
            )
            .unwrap();
        drop(f);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Per-peer serving load (P7): any script of requests from a few peers, whose jobs hold, finish
    /// or panic, never gives a peer more than [`SERVE_PER_PEER`] jobs or the node more than its capacity,
    /// and once every job has ended each ticket is back (a panic releases like a return).
    #[test]
    fn serve_jobs_never_exceed_the_per_peer_permits_and_always_release() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        use std::sync::atomic::AtomicUsize;
        struct Live(Arc<AtomicUsize>);
        impl Drop for Live {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        const CAP: usize = 10;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let mut runner = TestRunner::new(Config::with_cases(1_000));
        // (peer, 0 = hold until the end, 1 = return at once, 2 = panic at once)
        runner
            .run(
                &proptest::collection::vec((0u8..4, 0u8..3), 1..60),
                |script| {
                    rt.block_on(async {
                        let mut jobs = ServeJobs::new(CAP);
                        let gate = Arc::new(Semaphore::new(0));
                        let live: Vec<Arc<AtomicUsize>> =
                            (0..4).map(|_| Arc::new(AtomicUsize::new(0))).collect();
                        for (p, kind) in script {
                            let g = gate.clone();
                            let c = live[p as usize].clone();
                            let peer = PeerId::from([p; 64]);
                            jobs.try_spawn(peer, move || {
                                c.fetch_add(1, Ordering::SeqCst);
                                let guard = Live(c);
                                async move {
                                    let _guard = guard;
                                    match kind {
                                        0 => drop(g.acquire_owned().await),
                                        1 => {}
                                        _ => panic!("job failed"),
                                    }
                                }
                            });
                            tokio::task::yield_now().await;
                            let mut total = 0;
                            for c in &live {
                                let n = c.load(Ordering::SeqCst);
                                prop_assert!(n <= SERVE_PER_PEER, "a peer holds {n} jobs");
                                total += n;
                            }
                            prop_assert!(total <= CAP, "{total} jobs over {CAP}");
                        }
                        gate.add_permits(1_000);
                        while jobs.tasks.join_next().await.is_some() {}
                        prop_assert_eq!(jobs.admitted.available_permits(), CAP);
                        for s in jobs.per_peer.values() {
                            prop_assert_eq!(s.available_permits(), SERVE_PER_PEER);
                        }
                        Ok(())
                    })
                },
            )
            .unwrap();
    }

    /// Asks `asked` of `p` with `ask_mask`, answers with `n` cells for each of `hashes` under
    /// `mask`, and returns the cells then waiting for a sidecar.
    async fn cells_kept_after(
        f: &mut Follower,
        p: PeerId,
        (asked, ask_mask): (B256, [u8; 16]),
        (hashes, mask, n): (Vec<B256>, [u8; 16], usize),
    ) -> usize {
        f.send_cell_fetches(vec![crate::services::custody::Delta {
            peer: p,
            hashes: vec![asked],
            mask: ask_mask,
        }]);
        let id = f.tx_reqs.open[&p].back().unwrap().1;
        let lists = vec![vec![Bytes::from(vec![7u8; CELL_BYTES]); n]; hashes.len()];
        f.on_event(Event::Message {
            peer: p,
            msg: Message::Cells {
                id,
                hashes,
                cells: Raw(alloy_rlp::encode(&lists).into()),
                mask,
            },
            held: Default::default(),
        })
        .await;
        f.pending_cell_replies.q.iter().map(|c| c.cells.len()).sum()
    }

    /// A `Cells` reply keeps nothing for a hash not asked, for a mask other than the one
    /// asked, beyond the asked columns of a six-blob transaction, or twice for one hash.
    #[tokio::test]
    async fn a_cells_reply_keeps_only_asked_hashes_and_cells_within_the_mask() {
        let mut f = follower("f5446");
        let p = pid(1);
        connect(&mut f, p, 1);
        f.known.get_mut(&p).unwrap().version = 72;
        let all = [0xff; 16];
        let mut one = [0u8; 16];
        one[0] = 1;
        let h = B256::repeat_byte(0xaa);
        let other = B256::repeat_byte(0xab);
        let full = 128 * 6;
        let kept = cells_kept_after(&mut f, p, (h, all), (vec![other], all, 600)).await;
        assert_eq!(kept, 0, "{kept} cells kept for a hash never asked");
        let kept = cells_kept_after(&mut f, p, (h, all), (vec![h], all, full + 1)).await;
        assert_eq!(kept, 0, "{kept} cells kept beyond the mask");
        let kept = cells_kept_after(&mut f, p, (h, all), (vec![h], one, 1)).await;
        assert_eq!(kept, 0, "{kept} cells kept under a mask not asked");
        let kept = cells_kept_after(&mut f, p, (h, all), (vec![h, h], all, full)).await;
        assert_eq!(kept, full, "an asked full-mask answer is kept once");
    }

    /// A `Cells` reply under a mask not asked leaves the request open, so the asked
    /// answer after it is still kept.
    #[tokio::test]
    async fn a_wrong_mask_cells_reply_leaves_the_request_open() {
        let mut f = follower("f5446mask");
        let p = pid(1);
        connect(&mut f, p, 1);
        f.known.get_mut(&p).unwrap().version = 72;
        let h = B256::repeat_byte(0xaa);
        let mut one = [0u8; 16];
        one[0] = 1;
        f.send_cell_fetches(vec![crate::services::custody::Delta {
            peer: p,
            hashes: vec![h],
            mask: [0xff; 16],
        }]);
        let id = f.tx_reqs.open[&p].back().unwrap().1;
        for (mask, n) in [(one, 6), ([0xff; 16], 128 * 6)] {
            let lists = vec![vec![Bytes::from(vec![7u8; CELL_BYTES]); n]];
            f.on_event(Event::Message {
                peer: p,
                msg: Message::Cells {
                    id,
                    hashes: vec![h],
                    cells: Raw(alloy_rlp::encode(&lists).into()),
                    mask,
                },
                held: Default::default(),
            })
            .await;
        }
        let kept: usize = f.pending_cell_replies.q.iter().map(|c| c.cells.len()).sum();
        assert_eq!(
            kept,
            128 * 6,
            "the asked answer after a wrong-mask one is dropped"
        );
    }

    /// Full-mask waiting entries of 256 transactions hold no more than
    /// [`MAX_PENDING_CELL_BYTES`] of cells, and the newest stays.
    #[test]
    fn waiting_cells_are_capped_in_bytes() {
        let cell = Bytes::from(vec![7u8; CELL_BYTES]);
        let mut p = PendingCellReplies::default();
        let now = Instant::now();
        for i in 0..MAX_PENDING_CELL_REPLIES {
            p.push(PendingCell {
                peer: pid(1),
                hash: B256::with_last_byte(u8::try_from(i % 256).unwrap()),
                cells: vec![cell.clone(); 128 * 6],
                mask: [0xff; 16],
                at: now,
            });
        }
        let held: usize = p.q.iter().flat_map(|c| &c.cells).map(|b| b.len()).sum();
        assert!(held <= MAX_PENDING_CELL_BYTES, "{held} cell bytes held");
        assert_eq!(p.q.back().unwrap().hash, B256::with_last_byte(255));
    }

    /// The tick drops a waiting entry older than [`PENDING_CELLS_TIMEOUT`] with no
    /// `PooledTransactions` in between, and keeps a young one.
    #[tokio::test]
    async fn the_tick_drops_waiting_cells_past_their_timeout() {
        let mut f = follower("f5446tick");
        let now = Instant::now();
        let cell = |hash: u8, at: Instant| PendingCell {
            peer: pid(1),
            hash: B256::repeat_byte(hash),
            cells: vec![Bytes::from(vec![7u8; CELL_BYTES])],
            mask: [0xff; 16],
            at,
        };
        f.pending_cell_replies
            .push(cell(1, now - PENDING_CELLS_TIMEOUT));
        f.pending_cell_replies.push(cell(2, now));
        f.custody_tick(now);
        let left: Vec<B256> = f.pending_cell_replies.q.iter().map(|c| c.hash).collect();
        assert_eq!(
            left,
            vec![B256::repeat_byte(2)],
            "a timed-out entry is still held"
        );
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

    /// a serving job copies at most `MAX_SERVE` hashes of a request, in order.
    #[test]
    fn a_serving_job_copies_only_the_hashes_it_can_serve() {
        let many: Vec<B256> = (0..MAX_SERVE * 300)
            .map(|i| B256::from(alloy_primitives::U256::from(i as u64)))
            .collect();
        let s = served(&many);
        assert_eq!(s.len(), MAX_SERVE);
        assert_eq!(s[..], many[..MAX_SERVE]);
        assert_eq!(served(&many[..3]), many[..3].to_vec());
    }

    #[test]
    fn pooled_answer_omits_unknown_keeps_bytes_and_ids_order() {
        let known = raw(1, 4);
        let got = pooled_answer(&[h(1), h(9), h(2), h(1)], false, |x| {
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
        assert!(pooled_answer(&[h(9), h(8)], false, |_| None).is_empty());
    }

    #[test]
    fn pooled_answer_truncates_oversized_requests() {
        let hashes: Vec<B256> = (0..MAX_SERVE + 8)
            .map(|i| B256::from(alloy_primitives::U256::from(i as u64)))
            .collect();
        // every hash is known; only MAX_SERVE are served
        let got = pooled_answer(&hashes, false, |_| Some(raw(1, 1)));
        assert_eq!(got.len(), MAX_SERVE);
        // byte cap: first item always included, later ones stop at SOFT_LIMIT
        let big = raw(7, SOFT_LIMIT);
        let got = pooled_answer(&[h(1), h(2)], false, |x| {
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
        let got = pooled_answer(&[h(1)], false, |_| Some(typed.clone()));
        assert_eq!(got, vec![to_wire(&typed)]);
        assert_ne!(got[0].0.as_ref(), typed.as_ref());
    }

    /// A type-3 network wrapper `0x03 || rlp([body, (version,) blobs, commitments, proofs])` with
    /// `blobs`, one commitment and 128 cell proofs; `version` `None` is the EIP-4844 form without
    /// a version item.
    fn blob_wrapper(version: Option<u8>, blobs: Vec<Bytes>) -> Bytes {
        use alloy_rlp::Encodable;
        let body = vec![1u64, 2, 3];
        let mut fields = Vec::new();
        body.encode(&mut fields);
        if let Some(v) = version {
            v.encode(&mut fields);
        }
        blobs.encode(&mut fields);
        vec![Bytes::from(vec![0xaa; 48])].encode(&mut fields);
        vec![Bytes::from(vec![0xbb; 48]); 128].encode(&mut fields);
        let mut raw = vec![3u8];
        alloy_rlp::Header {
            list: true,
            payload_length: fields.len(),
        }
        .encode(&mut raw);
        raw.extend(fields);
        raw.into()
    }

    /// EIP-8070: an eth/72 `PooledTransactions` answer carries a type-3 transaction as
    /// `0x03 || rlp([tx_payload_body, wrapper_version, [], commitments, cell_proofs])`: the blobs
    /// field is the empty list `0xc0` (not the empty string `0x80`), the rest is unchanged and the
    /// transaction hash is the same. eth/66-71 and XDC eth/100-101 answers keep the blobs.
    #[test]
    fn an_eth72_pooled_answer_elides_the_blobs_of_a_type3_transaction() {
        let full = blob_wrapper(Some(1), vec![Bytes::from(vec![0x11; 131_072])]);
        let sent = |elide| pooled_answer(&[h(1)], elide, |_| Some(full.clone()));

        let got = sent(true);
        assert_eq!(got.len(), 1);
        let elided = from_wire(&got[0]);
        // the same wrapper built with an empty blob list (RLP `0xc0`)
        assert_eq!(elided, blob_wrapper(Some(1), vec![]));
        let (blobs, commitments, proofs) = xone_executor::tx::blob_sidecar(&elided).unwrap();
        let (_, c_full, p_full) = xone_executor::tx::blob_sidecar(&full).unwrap();
        assert!(blobs.is_empty(), "blobs not elided");
        assert_eq!((commitments, proofs), (c_full, p_full));
        assert_eq!(
            xone_executor::tx::consensus_encoding(&elided).unwrap(),
            xone_executor::tx::consensus_encoding(&full).unwrap(),
            "the consensus encoding (and so the hash) changed"
        );

        // eth/66-71 and XDC peers get the stored bytes unchanged
        assert_eq!(sent(false), vec![to_wire(&full)]);
        for v in [66, 67, 68, 69, 70, 71, 100, 101] {
            assert!(!elides_blobs(v), "eth/{v} elides");
        }
        assert!(elides_blobs(72) && elides_blobs(73));

        // only a version 1 type-3 wrapper is changed
        let v0 = blob_wrapper(None, vec![Bytes::from(vec![0x11; 64])]);
        let typed = raw(0x02, 8);
        for other in [v0, typed] {
            let got = pooled_answer(&[h(1)], true, |_| Some(other.clone()));
            assert_eq!(got, vec![to_wire(&other)]);
        }
    }

    /// The size announced for a type-3 transaction is that of what `PooledTransactions` serves
    /// the same peer, so a receiver's size check passes on eth/66-72: an announcement of the
    /// full wrapper followed by an elided eth/72 delivery is dropped as a mismatch.
    #[test]
    fn the_announced_size_matches_the_served_form_of_a_type3_transaction() {
        let full = blob_wrapper(Some(1), vec![Bytes::from(vec![0x11; 131_072])]);
        for v in [66, 67, 68, 69, 70, 71, 72, 73] {
            let got = pooled_answer(&[h(1)], elides_blobs(v), |_| Some(full.clone()));
            let delivered = Follower::geth_tx_size(&from_wire(&got[0]));
            let announced = u64::from(announced_size(Some(v), &full));
            assert!(
                !Follower::announced_mismatch(Some(&(3, announced)), 3, &[delivered]),
                "eth/{v}: announced {announced}, delivered {delivered}"
            );
        }
        // the full wrapper's size announced to an eth/72 peer that gets the elided form
        let got = pooled_answer(&[h(1)], true, |_| Some(full.clone()));
        let delivered = Follower::geth_tx_size(&from_wire(&got[0]));
        let full_size = u64::try_from(full.len()).unwrap();
        assert!(Follower::announced_mismatch(
            Some(&(3, full_size)),
            3,
            &[delivered]
        ));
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
