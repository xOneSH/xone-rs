//! Outbound transaction gossip: run [`propagate::broadcast`] on connected peers, send the
//! resulting packets, and record them on [`PropStats`].

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    sync::{Mutex, PoisonError},
    time::{SystemTime, UNIX_EPOCH},
};

use alloy_primitives::{keccak256, Address, B256};
use std::sync::Arc;
use xone_builder::txpool::{
    prop_stats::PropStats,
    propagate::{self, broadcast_with, Effect, Fanout, PeerId as NumId, PeerState, Wire},
    PoolTx,
};
use xone_net::{eth::Message, peers::Peers, rlpx::PeerId};

use super::to_wire;
use crate::config::TxIngress;

/// Most hashes kept for [`TxGossip`]'s first-sender and private sets. Each drops its oldest entries
/// when full, so a burst of new hashes neither wipes every peer's credit nor makes every private hash public.
const MAX_TRACKED: usize = 1 << 16;

/// The eth/72 cell mask of a node that does not answer `GetCells`: no column offered.
pub const NO_CELLS: xone_net::eth::CustodyBitmap = [0; 16];

/// Most pending transactions sent to a new peer.
const MAX_SYNC_TXS: usize = xone_builder::txpool::propagate::Q6_TXS;

/// the operator's outbound policy (`--txpool.gossip`, `.mode`, `--txpool.nolocalgossip`).
#[derive(Debug, Clone, Default)]
pub struct GossipCfg {
    pub to: TxIngress,
    pub fanout: Fanout,
    pub no_local: bool,
    /// The senders of `--txpool.locals`.
    pub locals: HashSet<Address>,
    /// `--net.serve-cells` (or `--net.eth73`): inbound `GetCells` are answered, so an eth/72
    /// announcement may name the held columns. Off (the default), the announcement carries an
    /// all-zero cell mask, since a request for those cells would get no answer.
    pub serve_cells: bool,
}

/// Maps a 512-bit node id to the numeric [`NumId`] the packer uses.
pub fn num_id(id: &PeerId) -> NumId {
    let h = keccak256(id.as_slice());
    let mut w = [0u8; 8];
    w.copy_from_slice(&h[..8]);
    u64::from_be_bytes(w)
}

/// eth/100 and eth/101, and anything below eth/68, only carry full `Transactions` (0x02).
pub fn wire_of(eth_version: u64) -> Wire {
    match eth_version {
        68..=99 => Wire::Announce,
        _ => Wire::Full,
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Shared gossip state: per-peer known-tx sets and the packer's stable key.
pub struct TxGossip {
    peers: Peers,
    me: NumId,
    key: [u8; 16],
    /// Numeric packer id → live `PeerId`.
    ids: Mutex<HashMap<NumId, PeerId>>,
    states: Mutex<HashMap<NumId, PeerState>>,
    cfg: GossipCfg,
    /// hashes kept out of gossip (`--txpool.nolocalgossip`), with their insertion order.
    private: Mutex<(HashSet<B256>, VecDeque<B256>)>,
    /// the first peer to deliver each pooled hash, for the inclusion score of the dropper, and the
    /// order the hashes came in (oldest out first).
    first: Mutex<(HashMap<B256, PeerId>, VecDeque<B256>)>,
}

impl TxGossip {
    pub fn new(peers: Peers, self_id: PeerId) -> Self {
        Self::with_cfg(peers, self_id, GossipCfg::default())
    }

    pub fn with_cfg(peers: Peers, self_id: PeerId, cfg: GossipCfg) -> Self {
        let me = num_id(&self_id);
        let h = keccak256(self_id.as_slice());
        let mut key = [0u8; 16];
        key.copy_from_slice(&h[..16]);
        Self {
            peers,
            me,
            key,
            ids: Mutex::new(HashMap::new()),
            states: Mutex::new(HashMap::new()),
            cfg,
            private: Mutex::new((HashSet::new(), VecDeque::new())),
            first: Mutex::new((HashMap::new(), VecDeque::new())),
        }
    }

    /// Keep these hashes (local RPC submissions) out of gossip when `--txpool.nolocalgossip` is set.
    pub fn keep_private(&self, hashes: impl IntoIterator<Item = B256>) {
        if self.cfg.no_local {
            let mut p = self.private.lock().unwrap_or_else(PoisonError::into_inner);
            let (set, order) = &mut *p;
            for h in hashes {
                if set.insert(h) {
                    order.push_back(h);
                }
                // oldest first; `order` and `set` hold the same hashes
                while order.len() > MAX_TRACKED {
                    if let Some(old) = order.pop_front() {
                        set.remove(&old);
                    }
                }
            }
        }
    }

    /// Undo [`Self::keep_private`] for submissions the pool refused: they are not local
    /// transactions, and must not take the place of ones that are.
    pub fn forget_private(&self, hashes: impl IntoIterator<Item = B256>) {
        let mut p = self.private.lock().unwrap_or_else(PoisonError::into_inner);
        let (set, order) = &mut *p;
        for h in hashes {
            // free its FIFO slot too, or refused raws push real private hashes out;
            // refused hashes are the newest, so search from the back
            if set.remove(&h) {
                if let Some(i) = order.iter().rposition(|x| *x == h) {
                    order.remove(i);
                }
            }
        }
    }

    /// Whether `h` is private: a peer's `GetPooledTransactions` for it is answered empty.
    pub fn is_private(&self, h: &B256) -> bool {
        self.cfg.no_local
            && self
                .private
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .0
                .contains(h)
    }

    /// a canonical block included `hashes`: credit the peers that sent them first.
    pub fn included(&self, hashes: &[B256]) {
        let mut credit: BTreeMap<PeerId, u32> = BTreeMap::new();
        {
            let mut g = self.first.lock().unwrap_or_else(PoisonError::into_inner);
            let (f, order) = &mut *g;
            for h in hashes {
                if let Some(p) = f.remove(h) {
                    *credit.entry(p).or_default() += 1;
                }
            }
            // a stale order entry would later evict the same hash delivered again too early
            if !credit.is_empty() {
                order.retain(|x| f.contains_key(x));
            }
        }
        self.peers.credit_inclusion(&credit);
    }

    /// The peer credited for `h` when a block includes it.
    #[cfg(test)]
    pub(crate) fn first_sender(&self, h: &B256) -> Option<PeerId> {
        let f = self.first.lock().unwrap_or_else(PoisonError::into_inner);
        f.0.get(h).copied()
    }

    fn ids(&self) -> std::sync::MutexGuard<'_, HashMap<NumId, PeerId>> {
        self.ids.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn states(&self) -> std::sync::MutexGuard<'_, HashMap<NumId, PeerState>> {
        self.states.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The sending peer already holds these hashes; do not bounce them back. `delivered`: the peer sent
    /// the transactions themselves, not only their hashes, so it is their first sender unless another peer
    /// delivered them before (an announcement earns no inclusion credit).
    pub fn note_known(&self, peer: &PeerId, hashes: &[B256], delivered: bool) {
        if delivered {
            let mut g = self.first.lock().unwrap_or_else(PoisonError::into_inner);
            let (f, order) = &mut *g;
            for h in hashes {
                if let std::collections::hash_map::Entry::Vacant(e) = f.entry(*h) {
                    e.insert(*peer);
                    order.push_back(*h);
                }
            }
            while order.len() > MAX_TRACKED {
                if let Some(old) = order.pop_front() {
                    f.remove(&old);
                }
            }
        }
        let id = num_id(peer);
        // `ids` before `states`, the order of `broadcast`: never both held the other way round
        self.ids().insert(id, *peer);
        let mut st = self.states();
        let e = st
            .entry(id)
            .or_insert_with(|| PeerState::new(id, Wire::Full));
        for h in hashes {
            e.known.add(*h);
        }
    }

    /// geth `syncTransactions` (`eth/sync.go`, XDPoSChain v2.7.1): a peer that just connected is sent the
    /// pool's pending transactions, in packs of about 100 KiB, so that one pooled while the peer was away
    /// still reaches it. The same outbound policy as [`Self::broadcast`] applies (`--txpool.gossip`,
    /// `--txpool.nolocalgossip`). At most [`MAX_SYNC_TXS`] are sent (geth sends them all, one pack at a
    /// time; here every pack is queued at once and the peer's outbound queue holds 64 messages, so the bound
    /// counts transactions, not packs: 4,096 large ones can fill the queue and the later packs are dropped as Busy).
    /// Returns the effects it sent.
    pub fn sync_new_peer(
        &self,
        peer: &PeerId,
        version: u64,
        pending: &[Arc<PoolTx>],
        raws: &HashMap<B256, alloy_primitives::Bytes>,
        stats: &PropStats,
    ) -> Vec<Effect> {
        if self.cfg.to == TxIngress::None {
            return Vec::new();
        }
        let trusted = self
            .peers
            .snapshot()
            .iter()
            .any(|p| p.id == *peer && (p.trusted || p.r#static));
        if !self.cfg.to.takes(trusted) {
            return Vec::new();
        }
        let txs: Vec<Arc<PoolTx>> = pending
            .iter()
            .filter(|t| {
                !(self.cfg.no_local
                    && (self.cfg.locals.contains(&t.from()) || self.is_private(&t.hash)))
            })
            .take(MAX_SYNC_TXS)
            .cloned()
            .collect();
        if txs.is_empty() {
            return Vec::new();
        }
        let nid = num_id(peer);
        // `ids` before `states`, as in `broadcast`
        self.ids().insert(nid, *peer);
        let fx = {
            let mut states = self.states();
            // a new session: what an earlier one knew does not count
            let st = states
                .entry(nid)
                .insert_entry(PeerState::new(nid, wire_of(version)))
                .into_mut();
            propagate::sync_new_peer(st, &txs)
        };
        stats.apply_effects(&fx, now_unix());
        self.send_effects(
            &fx,
            &HashMap::from([(nid, *peer)]),
            &HashMap::from([(nid, version)]),
            raws,
        );
        fx
    }

    /// Pack and send newly executable transactions, then record the effects on `stats`.
    pub fn broadcast(
        &self,
        txs: &[Arc<PoolTx>],
        raws: &HashMap<B256, alloy_primitives::Bytes>,
        stats: &PropStats,
    ) {
        if txs.is_empty() || self.cfg.to == TxIngress::None {
            return;
        }
        // local transactions stay private; a sender of `--txpool.locals` marks its hash
        let kept: Vec<Arc<PoolTx>>;
        let txs = if self.cfg.no_local {
            self.keep_private(
                txs.iter()
                    .filter(|t| self.cfg.locals.contains(&t.from()))
                    .map(|t| t.hash),
            );
            kept = txs
                .iter()
                .filter(|t| !self.is_private(&t.hash))
                .cloned()
                .collect();
            if kept.is_empty() {
                return;
            }
            &kept[..]
        } else {
            txs
        };
        let mut snap = self.peers.snapshot();
        snap.retain(|p| self.cfg.to.takes(p.trusted || p.r#static));
        let live: HashMap<NumId, (PeerId, Wire)> = snap
            .iter()
            .map(|p| (num_id(&p.id), (p.id, wire_of(p.eth_version))))
            .collect();
        let versions: HashMap<NumId, u64> = snap
            .iter()
            .map(|p| (num_id(&p.id), p.eth_version))
            .collect();

        let mut ids = self.ids();
        let mut states = self.states();
        ids.retain(|k, _| live.contains_key(k));
        states.retain(|k, _| live.contains_key(k));
        let mut pack: Vec<PeerState> = Vec::with_capacity(live.len());
        for (nid, (pid, wire)) in &live {
            ids.insert(*nid, *pid);
            let st = states
                .entry(*nid)
                .or_insert_with(|| PeerState::new(*nid, *wire));
            st.wire = *wire;
            pack.push(st.clone());
        }
        let fx = dispatch(
            &mut pack,
            txs,
            &self.key,
            self.me,
            stats,
            now_unix(),
            self.cfg.fanout,
        );
        for st in pack {
            states.insert(st.id, st);
        }
        let lookup = ids.clone();
        drop(ids);
        drop(states);

        self.send_effects(&fx, &lookup, &versions, raws);
    }

    /// Put the effects on the wire. A transaction without an encoding in `raws` is skipped.
    fn send_effects(
        &self,
        fx: &[Effect],
        lookup: &HashMap<NumId, PeerId>,
        versions: &HashMap<NumId, u64>,
        raws: &HashMap<B256, alloy_primitives::Bytes>,
    ) {
        for e in fx {
            match e {
                Effect::Transactions { peer, hashes } => {
                    let Some(pid) = lookup.get(peer) else {
                        continue;
                    };
                    let packet: Vec<_> = hashes
                        .iter()
                        .filter_map(|h| raws.get(h).map(to_wire))
                        .collect();
                    if !packet.is_empty() {
                        let _ = self.peers.send(pid, Message::Transactions(packet));
                    }
                }
                Effect::Announce {
                    peer,
                    hashes,
                    kinds,
                    sizes,
                    sources,
                    nonces,
                } => {
                    // an eth/68..71 peer gets the hashes of what is not pushed to it (blob
                    // and large transactions always) and fetches them. XDC eth/100 and eth/101 have
                    // no `NewPooledTransactionHashes` (0x08 is a legacy order message), and eth/72
                    // needs a cell custody mask: those announcements are recorded, not sent.
                    let Some(pid) = lookup.get(peer) else {
                        continue;
                    };
                    // the announced size is that of what `GetPooledTransactions` serves (a blob
                    // transaction with its sidecar, its blobs elided on eth/72); geth drops a peer
                    // whose delivery differs
                    let version = versions.get(peer).copied();
                    let sizes: Vec<u32> = hashes
                        .iter()
                        .zip(sizes)
                        .map(|(h, s)| {
                            raws.get(h)
                                .map_or(*s, |r| super::chain::announced_size(version, r))
                        })
                        .collect();
                    if let Some(msg) = announcement(
                        version,
                        hashes,
                        kinds,
                        &sizes,
                        sources,
                        nonces,
                        self.cfg.serve_cells,
                    ) {
                        let _ = self.peers.send(pid, msg);
                    }
                }
            }
        }
    }
}

/// The `NewPooledTransactionHashes` for an announce effect to a peer at `version`, or `None` when
/// the peer's protocol has no such message. Only a peer on the EIP-8077 devnet version
/// (`--net.eth-tx-sender-announce`) gets `sources` and `nonces`, which must then have the length
/// of `hashes`; every other version gets the announcement it always got.
///
/// The eth/72 cell mask (EIP-8070) names the columns this node will hand out on `GetCells`:
/// the held columns when `serve_cells` is on, and none (all zero) when it is off, as inbound
/// `GetCells` then get no answer.
pub fn announcement(
    version: Option<u64>,
    hashes: &[B256],
    kinds: &[u8],
    sizes: &[u32],
    sources: &[Address],
    nonces: &[u64],
    serve_cells: bool,
) -> Option<Message> {
    use xone_net::eth::sender_announce;
    let v = version.filter(|v| (68..=72).contains(v) || sender_announce::carries_sources(*v))?;
    if hashes.is_empty() {
        return None;
    }
    let with_sources = sender_announce::carries_sources(v);
    if with_sources && (sources.len() != hashes.len() || nonces.len() != hashes.len()) {
        return None;
    }
    Some(Message::NewPooledHashes(xone_net::eth::NewPooledHashes {
        types: alloy_primitives::Bytes::copy_from_slice(kinds),
        sizes: sizes.iter().map(|s| u64::from(*s)).collect(),
        hashes: hashes.to_vec(),
        // the columns held, not only the custody set; the EIP-8077 version is eth/72 underneath
        // and only the columns a `GetCells` would be answered for (none without serving)
        mask: (v == 72 || with_sources).then(|| {
            if serve_cells {
                super::custody::announce_mask(hashes)
            } else {
                NO_CELLS
            }
        }),
        sources: with_sources.then(|| sources.to_vec()),
        nonces: with_sources.then(|| nonces.to_vec()),
    }))
}

/// Run [`broadcast`] and record the effects on `stats`. Returns the effects so the caller can send them.
pub fn dispatch(
    peers: &mut [PeerState],
    txs: &[Arc<PoolTx>],
    key: &[u8; 16],
    me: NumId,
    stats: &PropStats,
    now: u64,
    fanout: Fanout,
) -> Vec<Effect> {
    let fx = broadcast_with(peers, txs, key, me, fanout);
    stats.apply_effects(&fx, now);
    fx
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, Bytes, U256};
    use xone_builder::txpool::propagate::Wire;
    use xone_executor::tx::Tx;

    fn h(n: u64) -> B256 {
        let mut b = [0u8; 32];
        b[24..].copy_from_slice(&n.to_be_bytes());
        B256::from(b)
    }

    fn tx(n: u64) -> Arc<PoolTx> {
        Arc::new(PoolTx {
            hash: h(n),
            size: 200,
            tx: Tx {
                ty: 0,
                chain_id: None,
                nonce: n,
                gas_price: U256::from(1),
                priority_fee: None,
                gas: 21_000,
                to: None,
                value: U256::ZERO,
                data: Bytes::new(),
                access_list: vec![],
                from: Address::repeat_byte(1),
                blob_fee_cap: None,
                blob_hashes: vec![],
                authorizations: vec![],
                authorities: vec![],
                frame: None,
            },
            pq: None,
        })
    }

    #[test]
    fn dispatch_records_full_sends_on_stats() {
        let mut ps = vec![
            PeerState::new(1, Wire::Full),
            PeerState::new(2, Wire::Full),
            PeerState::new(3, Wire::Full),
        ];
        let stats = PropStats::new();
        let t = tx(1);
        stats.seen(t.hash, 10);
        let fx = dispatch(
            &mut ps,
            std::slice::from_ref(&t),
            &[7; 16],
            99,
            &stats,
            11,
            Fanout::Sqrt,
        );
        assert!(fx.iter().any(|e| matches!(e, Effect::Transactions { .. })));
        let rec = &stats.current_json()[format!("{:#x}", t.hash)];
        assert!(rec["full"].as_u64().unwrap_or(0) >= 1, "{rec}");
        assert_eq!(rec["lastPropagated"], 11);
        // second broadcast to the same peers is empty (known)
        assert!(dispatch(&mut ps, &[t], &[7; 16], 99, &stats, 12, Fanout::Sqrt).is_empty());
    }

    /// announcements go to eth/68..71 peers only; XDC eth/100 and eth/101, eth/72 (no
    /// custody mask here) and an unknown peer get none.
    #[test]
    fn announcements_go_to_eth68_to_71_only() {
        let hs = [h(1), h(2)];
        let msg = announcement(Some(68), &hs, &[3, 2], &[131_200, 120], &[], &[], true);
        let Some(Message::NewPooledHashes(a)) = msg else {
            panic!("eth/68 gets an announcement");
        };
        assert_eq!(a.hashes, hs.to_vec());
        assert_eq!(a.types.as_ref(), &[3u8, 2]);
        assert_eq!(a.sizes, vec![131_200, 120]);
        assert!(a.mask.is_none());
        assert!(announcement(Some(71), &hs, &[3, 2], &[1, 1], &[], &[], true).is_some());
        let Some(Message::NewPooledHashes(a72)) =
            announcement(Some(72), &hs, &[3, 2], &[1, 1], &[], &[], true)
        else {
            panic!("eth/72 should announce");
        };
        assert_eq!(a72.mask, Some(xone_net::eth::CUSTODY_BITMAP_ALL));
        for v in [Some(63), Some(100), Some(101), None] {
            assert!(
                announcement(v, &hs, &[3, 2], &[1, 1], &[], &[], true).is_none(),
                "{v:?}"
            );
        }
        assert!(announcement(Some(68), &[], &[], &[], &[], &[], true).is_none());
    }

    /// Without `--net.serve-cells` an inbound `GetCells` gets no answer, so the eth/72 (and
    /// EIP-8077 devnet) announcement offers no column; with it, the held columns as before. Peers
    /// below eth/72 get no mask either way.
    #[test]
    fn the_cell_mask_offers_no_column_unless_cells_are_served() {
        use xone_net::eth::sender_announce::VERSION;
        let hs = [h(1), h(2)];
        let mask = |v: u64, serve: bool| {
            let srcs = [Address::repeat_byte(0xaa), Address::repeat_byte(0xbb)];
            let (src, nonces): (&[Address], &[u64]) = if v == VERSION {
                (&srcs, &[1, 2])
            } else {
                (&[], &[])
            };
            match announcement(Some(v), &hs, &[3, 2], &[1, 1], src, nonces, serve) {
                Some(Message::NewPooledHashes(a)) => a.mask,
                other => panic!("eth/{v} announces, got {other:?}"),
            }
        };
        assert_eq!(mask(72, false), Some(NO_CELLS));
        assert_eq!(mask(VERSION, false), Some(NO_CELLS));
        assert_eq!(mask(72, true), Some(xone_net::eth::CUSTODY_BITMAP_ALL));
        assert_eq!(mask(VERSION, true), Some(xone_net::eth::CUSTODY_BITMAP_ALL));
        for v in 68..=71 {
            assert_eq!(mask(v, false), None, "eth/{v}");
            assert_eq!(mask(v, true), None, "eth/{v}");
        }
        assert!(
            !GossipCfg::default().serve_cells,
            "off unless --net.serve-cells"
        );
    }

    /// Only a peer on the EIP-8077 devnet version gets the sources and nonces; an eth/68-72
    /// peer gets the same announcement with or without them in the effect.
    #[test]
    fn sender_and_nonce_are_announced_only_on_the_devnet_version() {
        use xone_net::eth::sender_announce::VERSION;
        let hs = [h(1), h(2)];
        let src = [Address::repeat_byte(0xaa), Address::repeat_byte(0xbb)];
        let nonces = [3u64, 9];
        let Some(Message::NewPooledHashes(a)) =
            announcement(Some(VERSION), &hs, &[2, 6], &[1, 1], &src, &nonces, true)
        else {
            panic!("the devnet version announces");
        };
        assert_eq!(a.sources, Some(src.to_vec()));
        assert_eq!(a.nonces, Some(nonces.to_vec()));
        assert!(a.mask.is_some());
        for v in 68..=72u64 {
            let with = announcement(Some(v), &hs, &[2, 6], &[1, 1], &src, &nonces, true);
            let without = announcement(Some(v), &hs, &[2, 6], &[1, 1], &[], &[], true);
            assert_eq!(with, without, "eth/{v}");
            let Some(Message::NewPooledHashes(a)) = with else {
                panic!("eth/{v} announces");
            };
            assert!(a.sources.is_none() && a.nonces.is_none(), "eth/{v}");
        }
        // lists of another length are not sent on the devnet version
        assert!(announcement(
            Some(VERSION),
            &hs,
            &[2, 6],
            &[1, 1],
            &src[..1],
            &nonces,
            true
        )
        .is_none());
    }

    /// a blob transaction is only announced, never pushed, on every Ethereum peer.
    #[test]
    fn a_blob_transaction_is_announced_not_pushed() {
        let mut t = (*tx(1)).clone();
        t.tx.ty = 3;
        let txs = vec![Arc::new(t)];
        let mut peers: Vec<PeerState> =
            (1..=4).map(|i| PeerState::new(i, Wire::Announce)).collect();
        let fx = dispatch(
            &mut peers,
            &txs,
            &[0; 16],
            99,
            &PropStats::default(),
            0,
            Fanout::Sqrt,
        );
        assert!(
            fx.iter().all(|e| !matches!(e, Effect::Transactions { .. })),
            "{fx:?}"
        );
        assert_eq!(
            fx.iter()
                .filter(|e| matches!(e, Effect::Announce { .. }))
                .count(),
            4
        );
    }

    /// `max:2` sends the transaction whole to two peers and announces it to the rest.
    #[test]
    fn max_fanout_sends_whole_to_that_many_peers() {
        let mut ps: Vec<PeerState> = (1..=5).map(|i| PeerState::new(i, Wire::Announce)).collect();
        let fx = dispatch(
            &mut ps,
            &[tx(1)],
            &[7; 16],
            99,
            &PropStats::default(),
            0,
            Fanout::Max(2),
        );
        let whole = |fx: &[Effect]| {
            fx.iter()
                .filter(|e| matches!(e, Effect::Transactions { .. }))
                .count()
        };
        assert_eq!(whole(&fx), 2);
        let mut ps: Vec<PeerState> = (1..=5).map(|i| PeerState::new(i, Wire::Announce)).collect();
        let all = dispatch(
            &mut ps,
            &[tx(1)],
            &[7; 16],
            99,
            &PropStats::default(),
            0,
            Fanout::All,
        );
        assert_eq!(whole(&all), 5);
    }

    fn gossip(cfg: GossipCfg) -> TxGossip {
        let key = secp256k1::SecretKey::from_secret_bytes([3; 32]).unwrap();
        let (peers, _ev) = Peers::new(xone_net::peers::Config::new("t", 1, B256::ZERO), key);
        TxGossip::with_cfg(peers, PeerId::repeat_byte(9), cfg)
    }

    /// a new peer is sent the pending pool in packs of at most about 100 KiB; a private transaction of
    /// `--txpool.nolocalgossip`, and every transaction under `--txpool.gossip none`, are not sent.
    #[test]
    fn a_new_peer_is_synced_with_the_pending_pool() {
        let pending: Vec<Arc<PoolTx>> = (0..1000)
            .map(|n| {
                let mut t = (*tx(n)).clone();
                t.size = 2000;
                Arc::new(t)
            })
            .collect();
        let peer = PeerId::repeat_byte(5);
        let sent = |fx: &[Effect]| -> Vec<usize> {
            fx.iter()
                .map(|e| match e {
                    Effect::Transactions { hashes, .. } => hashes.len(),
                    _ => 0,
                })
                .collect()
        };
        let g = gossip(GossipCfg::default());
        let fx = g.sync_new_peer(&peer, 100, &pending, &HashMap::new(), &PropStats::default());
        let n = sent(&fx);
        assert_eq!(n.iter().sum::<usize>(), 1000);
        // 2,000-byte transactions: a pack closes at the first one past 100 KiB, so 52 fit
        assert!(n.len() > 1 && n.iter().all(|c| *c <= 52), "{n:?}");
        // a reconnect is a new session: the pool is sent again
        let fx = g.sync_new_peer(&peer, 100, &pending, &HashMap::new(), &PropStats::default());
        assert_eq!(sent(&fx).iter().sum::<usize>(), 1000);

        let cfg = GossipCfg {
            no_local: true,
            locals: [Address::repeat_byte(1)].into(),
            ..GossipCfg::default()
        };
        let g = gossip(cfg);
        let fx = g.sync_new_peer(&peer, 100, &pending, &HashMap::new(), &PropStats::default());
        assert!(fx.is_empty(), "every pending tx is from a local sender");

        let off = gossip(GossipCfg {
            to: TxIngress::None,
            ..GossipCfg::default()
        });
        assert!(off
            .sync_new_peer(&peer, 100, &pending, &HashMap::new(), &PropStats::default())
            .is_empty());
    }

    /// no more than `MAX_SYNC_TXS` go to one new peer.
    #[test]
    fn a_new_peer_sync_is_bounded() {
        let pending: Vec<Arc<PoolTx>> = (0..MAX_SYNC_TXS as u64 + 500).map(tx).collect();
        let g = gossip(GossipCfg::default());
        let fx = g.sync_new_peer(
            &PeerId::repeat_byte(5),
            101,
            &pending,
            &HashMap::new(),
            &PropStats::default(),
        );
        let total: usize = fx
            .iter()
            .map(|e| match e {
                Effect::Transactions { hashes, .. } => hashes.len(),
                _ => 0,
            })
            .sum();
        assert_eq!(total, MAX_SYNC_TXS);
    }

    /// with `nolocalgossip` a local sender's transaction is marked private (so never
    /// announced and never served); another sender's is not. Off, nothing is private.
    #[test]
    fn a_local_transaction_stays_private() {
        let cfg = GossipCfg {
            no_local: true,
            locals: [Address::repeat_byte(1)].into(),
            ..GossipCfg::default()
        };
        let g = gossip(cfg);
        let mut other = (*tx(2)).clone();
        other.tx.from = Address::repeat_byte(2);
        let (local, other) = (tx(1), Arc::new(other));
        g.broadcast(
            &[local.clone(), other.clone()],
            &HashMap::new(),
            &PropStats::default(),
        );
        assert!(g.is_private(&local.hash));
        assert!(!g.is_private(&other.hash));
        g.keep_private([h(7)]); // a local RPC submission
        assert!(g.is_private(&h(7)));
        let off = gossip(GossipCfg::default());
        off.keep_private([h(7)]);
        assert!(!off.is_private(&h(7)));
    }

    /// the inclusion credit goes to the peer that delivered a transaction, not to one that
    /// only announced its hash first; and a flood of new hashes drops the oldest entries instead of
    /// wiping every peer's pending credit.
    #[test]
    fn inclusion_credit_goes_to_the_deliverer_and_survives_a_flood() {
        let g = gossip(GossipCfg::default());
        let (announcer, deliverer) = (PeerId::repeat_byte(1), PeerId::repeat_byte(2));
        let first = |g: &TxGossip, x: &B256| g.first.lock().unwrap().0.get(x).copied();
        g.note_known(&announcer, &[h(1)], false);
        g.note_known(&deliverer, &[h(1)], true);
        g.note_known(&announcer, &[h(1)], true);
        assert_eq!(first(&g, &h(1)), Some(deliverer));
        let flood: Vec<B256> = (100..100 + MAX_TRACKED as u64).map(h).collect();
        g.note_known(&announcer, &flood, true);
        assert_eq!(g.first.lock().unwrap().0.len(), MAX_TRACKED);
        assert_eq!(first(&g, &h(1)), None, "the oldest is out");
        assert_eq!(first(&g, &h(100)), Some(announcer), "not cleared whole");
        g.included(&[h(100)]);
        assert_eq!(first(&g, &h(100)), None, "credited once");
        // round 2: delivered again (a reorg), it keeps its place behind the newer hashes
        g.note_known(&deliverer, &[h(100)], true);
        g.note_known(&announcer, &[h(1)], true);
        assert_eq!(
            first(&g, &h(100)),
            Some(deliverer),
            "not evicted by its old entry"
        );
    }

    /// `note_known` and `broadcast` run at once without an outer lock and do not deadlock
    /// (they took `states`/`ids` in opposite orders).
    #[test]
    fn note_known_and_broadcast_do_not_deadlock() {
        let g = Arc::new(gossip(GossipCfg::default()));
        let (tx_done, rx_done) = std::sync::mpsc::channel();
        let a = g.clone();
        let done = tx_done.clone();
        std::thread::spawn(move || {
            for _ in 0..20_000 {
                a.note_known(&PeerId::repeat_byte(1), &[h(1)], true);
            }
            let _ = done.send(());
        });
        let b = g.clone();
        std::thread::spawn(move || {
            for _ in 0..20_000 {
                b.broadcast(&[tx(1)], &HashMap::new(), &PropStats::default());
            }
            let _ = tx_done.send(());
        });
        for _ in 0..2 {
            rx_done
                .recv_timeout(std::time::Duration::from_secs(20))
                .expect("deadlock");
        }
    }

    /// a full private set drops its oldest hash, not all of them, and a refused submission
    /// is forgotten.
    #[test]
    fn the_private_set_drops_the_oldest_not_everything() {
        let g = gossip(GossipCfg {
            no_local: true,
            ..GossipCfg::default()
        });
        let n = |i: u64| B256::left_padding_from(&i.to_be_bytes());
        g.keep_private((0..=MAX_TRACKED as u64).map(n));
        assert!(!g.is_private(&n(0)));
        assert!(g.is_private(&n(1)) && g.is_private(&n(MAX_TRACKED as u64)));
        g.forget_private([n(5)]);
        assert!(!g.is_private(&n(5)));
        assert!(g.is_private(&n(6)));
        // round 2: added again, it is not evicted early by its old order entry
        g.keep_private([n(5)]);
        g.keep_private((1..=4).map(|i| n(MAX_TRACKED as u64 + i)));
        assert!(g.is_private(&n(5)), "kept");
        assert!(!g.is_private(&n(4)), "the oldest went");
    }

    #[test]
    fn refused_raws_do_not_evict_a_private_hash() {
        let g = gossip(GossipCfg {
            no_local: true,
            ..GossipCfg::default()
        });
        let n = |i: u64| B256::left_padding_from(&i.to_be_bytes());
        g.keep_private([n(0)]);
        for i in 1..=MAX_TRACKED as u64 + 1 {
            g.keep_private([n(i)]);
            g.forget_private([n(i)]);
        }
        assert!(g.is_private(&n(0)));
        // forget then keep again: one FIFO entry, so it is not dropped early
        g.keep_private([n(1)]);
        g.forget_private([n(1)]);
        g.keep_private([n(1)]);
        assert_eq!(g.private.lock().unwrap().1.len(), 2);
    }

    /// Over any peer set (Full and Announce wires), fanout and run of broadcasts of
    /// first-seen transactions, the propagation stats carry exactly what the effects sent: per hash the
    /// `full` and `announced` counts and the per-peer counts equal the effects, and `lastPropagated` is the
    /// clock of the last send of that hash.
    #[test]
    fn broadcasts_are_recorded_on_the_stats_as_sent() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        use std::collections::BTreeMap;
        let mut runner = TestRunner::new(Config::with_cases(200));
        runner
            .run(
                &(
                    proptest::collection::vec(any::<bool>(), 1..9),
                    proptest::collection::vec(proptest::collection::vec(1u64..6, 1..4), 1..5),
                    0u8..3,
                ),
                |(wires, rounds, fan)| {
                    let mut ps: Vec<PeerState> = wires
                        .iter()
                        .zip(1u64..)
                        .map(|(full, id)| {
                            PeerState::new(id, if *full { Wire::Full } else { Wire::Announce })
                        })
                        .collect();
                    let fanout = match fan {
                        0 => Fanout::Sqrt,
                        1 => Fanout::All,
                        _ => Fanout::Max(2),
                    };
                    let stats = PropStats::new();
                    // hash -> (full, announced, clock of the last send (0: none), sends per peer)
                    type Sends = (u64, u64, u64, BTreeMap<u64, (u64, u64)>);
                    let mut want: BTreeMap<B256, Sends> = BTreeMap::new();
                    for (i, round) in rounds.iter().enumerate() {
                        let now = 100 + i as u64;
                        let txs: Vec<_> = round.iter().map(|n| tx(*n)).collect();
                        for t in &txs {
                            stats.seen(t.hash, 1);
                            want.entry(t.hash).or_default();
                        }
                        let fx = dispatch(&mut ps, &txs, &[7; 16], 99, &stats, now, fanout);
                        for e in &fx {
                            let (peer, hashes, full) = match e {
                                Effect::Transactions { peer, hashes } => (peer, hashes, true),
                                Effect::Announce { peer, hashes, .. } => (peer, hashes, false),
                            };
                            for h in hashes {
                                let w = want.entry(*h).or_default();
                                let o = w.3.entry(*peer).or_default();
                                if full {
                                    w.0 += 1;
                                    o.0 += 1;
                                } else {
                                    w.1 += 1;
                                    o.1 += 1;
                                }
                                w.2 = now;
                            }
                        }
                    }
                    let cur = stats.current_json();
                    prop_assert_eq!(cur.as_object().map(|m| m.len()), Some(want.len()));
                    for (h, (full, announced, last, per_peer)) in &want {
                        let rec = &cur[format!("{h:#x}")];
                        prop_assert_eq!(rec["full"].as_u64(), Some(*full));
                        prop_assert_eq!(rec["announced"].as_u64(), Some(*announced));
                        prop_assert_eq!(
                            rec["lastPropagated"].as_u64(),
                            (*last != 0).then_some(*last)
                        );
                        prop_assert_eq!(
                            rec["peers"].as_object().map(|m| m.len()),
                            Some(per_peer.len())
                        );
                        for (peer, (f, a)) in per_peer {
                            let o = &rec["peers"][format!("{peer:#x}")];
                            prop_assert_eq!(o["full"].as_u64(), Some(*f));
                            prop_assert_eq!(o["announced"].as_u64(), Some(*a));
                        }
                    }
                    Ok(())
                },
            )
            .unwrap();
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        /// Through any run of keep and forget, the FIFO and the set hold the same hashes,
        /// so a forgotten hash leaves no slot behind, and `is_private` follows the run.
        #[test]
        fn prop_private_set_and_fifo_agree(run in crate::services::bounded_ops::ops(64, 400)) {
            use crate::services::bounded_ops::Op;
            let g = gossip(GossipCfg {
                no_local: true,
                ..GossipCfg::default()
            });
            let n = |k: u32| B256::left_padding_from(&k.to_be_bytes());
            let mut model = std::collections::HashSet::new();
            for op in run {
                match op {
                    Op::Push(k) => {
                        g.keep_private([n(k)]);
                        model.insert(k);
                    }
                    Op::Remove(k) => {
                        g.forget_private([n(k)]);
                        model.remove(&k);
                    }
                }
                let (len_set, len_order) = {
                    let p = g.private.lock().unwrap();
                    (p.0.len(), p.1.len())
                };
                proptest::prop_assert_eq!(len_set, len_order);
                proptest::prop_assert!(len_order <= MAX_TRACKED);
                for k in 0..64 {
                    proptest::prop_assert_eq!(g.is_private(&n(k)), model.contains(&k));
                }
            }
        }
    }
}
