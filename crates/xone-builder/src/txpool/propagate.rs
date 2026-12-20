//! Propagation as pure functions: what to send to which peer for new pool transactions
//! ([`broadcast`], [`sync_new_peer`]). Messages are values ([`Effect`]); there are no sockets, timers or
//! threads. The caller owns the peers and the wire.
//!
//! Sources, all at the pin: `eth/handler.go:770-824` (`BroadcastTransactions`), `:985-1030` (peer choice),
//! `eth/protocols/eth/broadcast.go`, `peer.go:30-60` and `:360-420`.

use super::PoolTx;
use alloy_primitives::{keccak256, Address, B256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};

pub type PeerId = u64;

/// `txMaxBroadcastSize`, `eth/handler.go:68`: a larger transaction is announced, never sent whole.
pub const MAX_TX_BROADCAST_SIZE: u64 = 4096;
/// `maxTxPacketSize`, `eth/protocols/eth/broadcast.go:28`: the size a packet fills before it is sent.
pub const MAX_TX_PACKET_SIZE: u64 = 100 * 1024;
/// `maxKnownTxs`, `peer.go:40`.
pub const MAX_KNOWN_TXS: usize = 32768;
/// `maxQueuedTxs` and `maxQueuedTxAnns`, `peer.go:50`, `:54`.
pub const MAX_QUEUED_TXS: usize = 4096;
/// Hashes in one announcement: `maxTxPacketSize` over 32 bytes per hash (`broadcast.go:121-142`).
pub const MAX_ANNOUNCE_HASHES: usize = 3200;

/// ADR-007 Q6: transactions in one gossip message (and in pool admission at once).
pub const Q6_TXS: usize = 4096;

/// What a peer's protocol version can carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wire {
    /// eth/68 and later: `NewPooledTransactionHashes` and `GetPooledTransactions` exist.
    Announce,
    /// eth/100 and eth/101 (`XDPOS2`, `XDPOS2RID`): code 0x08 is the legacy `OrderTxMsg`. Transactions
    /// travel only in `Transactions` (0x02) (`peer.go:380-398`).
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// `Transactions` (0x02): these transactions in full, as one packet.
    Transactions { peer: PeerId, hashes: Vec<B256> },
    /// `NewPooledTransactionHashes`: hash, type and size of each, with the EIP-8077 source and
    /// nonce of each ([`announced_origin`]). Only a peer on the EIP-8077 version gets the last two
    /// on the wire; the caller drops them for every other version.
    Announce {
        peer: PeerId,
        hashes: Vec<B256>,
        kinds: Vec<u8>,
        sizes: Vec<u32>,
        sources: Vec<Address>,
        nonces: Vec<u64>,
    },
}

/// The transaction hashes a peer already has or was sent (`knownTxs`), bounded.
#[derive(Debug, Default, Clone)]
pub struct Known {
    set: BTreeSet<B256>,
    order: VecDeque<B256>,
}

impl Known {
    pub fn contains(&self, h: &B256) -> bool {
        self.set.contains(h)
    }
    pub fn add(&mut self, h: B256) {
        if self.set.insert(h) {
            self.order.push_back(h);
            while self.order.len() > MAX_KNOWN_TXS {
                if let Some(old) = self.order.pop_front() {
                    self.set.remove(&old);
                }
            }
        }
    }
    pub fn len(&self) -> usize {
        self.set.len()
    }
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct PeerState {
    pub id: PeerId,
    pub wire: Wire,
    pub known: Known,
}

impl PeerState {
    pub fn new(id: PeerId, wire: Wire) -> Self {
        Self {
            id,
            wire,
            known: Known::default(),
        }
    }
}

/// `choosePeers`, `eth/handler.go:1000-1030`: the `ceil(sqrt(n))` peers with the lowest score receive a
/// transaction whole, the rest an announcement. The score depends on the node (`me`), the peer and the
/// sender, so one sender's transactions go to the same peers. geth keys SipHash with random bytes; the
/// key and the hash are not visible on the wire, so this uses keccak256 over the same inputs.
fn choose_peers(
    peers: &[PeerState],
    sender: &[u8],
    key: &[u8; 16],
    me: PeerId,
    fanout: Fanout,
) -> BTreeSet<PeerId> {
    let mut scored: Vec<(u64, PeerId)> = peers
        .iter()
        .map(|p| {
            let mut b = Vec::with_capacity(16 + 8 + 8 + sender.len());
            b.extend_from_slice(key);
            b.extend_from_slice(&me.to_be_bytes());
            b.extend_from_slice(&p.id.to_be_bytes());
            b.extend_from_slice(sender);
            let h = keccak256(&b);
            let mut w = [0u8; 8];
            w.copy_from_slice(&h[..8]);
            (u64::from_be_bytes(w), p.id)
        })
        .collect();
    scored.sort();
    let n = match fanout {
        Fanout::Sqrt => {
            let mut n = 0usize;
            while n * n < peers.len() {
                n += 1;
            }
            n
        }
        Fanout::All => peers.len(),
        Fanout::Max(n) => n,
    };
    scored.into_iter().take(n).map(|(_, id)| id).collect()
}

/// How many peers get a transaction whole (`--txpool.gossip.mode`); the rest get its hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Fanout {
    /// `ceil(sqrt(n))`, as geth.
    #[default]
    Sqrt,
    All,
    /// At most this many.
    Max(usize),
}

/// A type-3 transaction, or a type-6 transaction that carries blobs, is only announced.
fn blob_carrying(t: &PoolTx) -> bool {
    t.tx.ty == 3 || (t.tx.ty == 6 && !t.tx.blob_hashes.is_empty())
}

/// geth `BroadcastTransactions`: a large transaction or a blob transaction (EIP-4844 / EIP-8141,
/// its sidecar is not in `size`) is only announced, never pushed whole.
fn pushable(t: &PoolTx) -> bool {
    t.size <= MAX_TX_BROADCAST_SIZE && !blob_carrying(t)
}

/// EIP-8077 `(txsource, txnonce)` of a pool transaction: the account whose nonce it consumes and
/// that nonce. For types 0x00-0x04 the recovered signer and the `nonce` field; for an EIP-8141
/// frame transaction (type 6) its explicit `sender` field and its nonce (the EIP-8250
/// `nonce_seq` where keyed nonces apply), which the decoder keeps in `from` and `nonce`.
pub fn announced_origin(t: &PoolTx) -> (Address, u64) {
    (t.from(), t.tx.nonce)
}

fn announce_effect(peer: PeerId, c: &[Arc<PoolTx>]) -> Effect {
    Effect::Announce {
        peer,
        hashes: c.iter().map(|t| t.hash).collect(),
        kinds: c.iter().map(|t| t.tx.ty).collect(),
        sizes: c.iter().map(|t| size32(t)).collect(),
        sources: c.iter().map(|t| announced_origin(t).0).collect(),
        nonces: c.iter().map(|t| announced_origin(t).1).collect(),
    }
}

fn size32(t: &PoolTx) -> u32 {
    u32::try_from(t.size).unwrap_or(u32::MAX)
}

/// `BroadcastTransactions` plus the per-peer queues: for each new transaction and each peer that does not
/// know it, either the whole transaction (the chosen peers, small transactions) or its hash. Marks
/// everything as known to the peer, as `AsyncSend*` does. A peer on [`Wire::Full`] has no announcement,
/// so it gets every transaction whole, of any size: canonical `txBroadcastLoop` sends the rest of the
/// peers the transaction in full on its second `BroadcastTransactions(txs, false)` call for any peer
/// below xdc165 (`eth/handler.go:1131-1138`). A blob transaction is marked known and not sent.
pub fn broadcast(
    peers: &mut [PeerState],
    txs: &[Arc<PoolTx>],
    key: &[u8; 16],
    me: PeerId,
) -> Vec<Effect> {
    broadcast_with(peers, txs, key, me, Fanout::Sqrt)
}

/// [`broadcast`] with the full-send fan-out `fanout`.
pub fn broadcast_with(
    peers: &mut [PeerState],
    txs: &[Arc<PoolTx>],
    key: &[u8; 16],
    me: PeerId,
    fanout: Fanout,
) -> Vec<Effect> {
    let mut whole: BTreeMap<PeerId, Vec<Arc<PoolTx>>> = BTreeMap::new();
    let mut ann: BTreeMap<PeerId, Vec<Arc<PoolTx>>> = BTreeMap::new();
    for t in txs {
        let direct = if !pushable(t) {
            BTreeSet::new()
        } else {
            choose_peers(peers, t.from().as_slice(), key, me, fanout)
        };
        for p in peers.iter() {
            if p.known.contains(&t.hash) {
                continue;
            }
            let dst = if direct.contains(&p.id) || (p.wire == Wire::Full && !blob_carrying(t)) {
                &mut whole
            } else {
                &mut ann
            };
            dst.entry(p.id).or_default().push(t.clone());
        }
    }
    let mut out = Vec::new();
    let by_id: BTreeMap<PeerId, usize> = peers.iter().enumerate().map(|(i, p)| (p.id, i)).collect();
    for (id, mut list) in whole {
        // Older broadcasts are dropped when the queue is over its cap (`broadcast.go:81`).
        if list.len() > MAX_QUEUED_TXS {
            list.drain(..list.len() - MAX_QUEUED_TXS);
        }
        let Some(&i) = by_id.get(&id) else { continue };
        for t in &list {
            peers[i].known.add(t.hash);
        }
        for packet in packets(&list) {
            out.push(Effect::Transactions {
                peer: id,
                hashes: packet,
            });
        }
    }
    for (id, mut list) in ann {
        if list.len() > MAX_QUEUED_TXS {
            list.drain(..list.len() - MAX_QUEUED_TXS);
        }
        let Some(&i) = by_id.get(&id) else { continue };
        for t in &list {
            peers[i].known.add(t.hash);
        }
        if peers[i].wire == Wire::Full {
            continue;
        }
        for c in list.chunks(MAX_ANNOUNCE_HASHES) {
            out.push(announce_effect(id, c));
        }
    }
    out
}

/// Split into packets: a packet takes transactions until it holds at least `MAX_TX_PACKET_SIZE` bytes,
/// so one may be larger by its last transaction (`broadcast.go:50-56`).
fn packets(txs: &[Arc<PoolTx>]) -> Vec<Vec<B256>> {
    let mut out = Vec::new();
    let mut cur: Vec<B256> = Vec::new();
    let mut size = 0u64;
    for t in txs {
        cur.push(t.hash);
        size += t.size;
        if size >= MAX_TX_PACKET_SIZE {
            out.push(std::mem::take(&mut cur));
            size = 0;
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// A peer that just connected gets the pending transactions, as canonical XDPoSChain v2.7.1 does
/// (`syncTransactions`, `eth/sync.go:45-100`, packs of about 100 KiB): whole to a [`Wire::Full`] peer, as
/// hashes to a [`Wire::Announce`] peer. A sign transaction dropped while a peer was away must reach it
/// (xOneGo `ce79ac6f`). `xone-node` calls it when a session starts.
pub fn sync_new_peer(peer: &mut PeerState, pending: &[Arc<PoolTx>]) -> Vec<Effect> {
    let fresh: Vec<Arc<PoolTx>> = pending
        .iter()
        .filter(|t| !peer.known.contains(&t.hash))
        .cloned()
        .collect();
    for t in &fresh {
        peer.known.add(t.hash);
    }
    match peer.wire {
        Wire::Full => packets(
            &fresh
                .iter()
                .filter(|t| !blob_carrying(t))
                .cloned()
                .collect::<Vec<_>>(),
        )
        .into_iter()
        .map(|hashes| Effect::Transactions {
            peer: peer.id,
            hashes,
        })
        .collect(),
        Wire::Announce => fresh
            .chunks(MAX_ANNOUNCE_HASHES)
            .map(|c| announce_effect(peer.id, c))
            .collect(),
    }
}
