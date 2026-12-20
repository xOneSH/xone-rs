//! The node's view for the ethstats board: [`ChainStats`] over the chain history and the
//! sync progress, [`PeerStats`] over the peer set. Plain reads, no waits beyond the history lock.

use std::{
    path::{Path, PathBuf},
    sync::{atomic::Ordering::Relaxed, Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use xone_net::peers::Peers;

use super::{chain::Progress, core::Core, hist::Stored, pool::PoolShared};
use crate::observe::{
    metrics::{MetricsSource, QueueStat, Snapshot, Tallies},
    BlockInfo, ChainStats, PeerStats,
};
use xone_sync::store::Store;

/// geth `eth_gasPrice` is the 1559 base fee plus tip; the board shows it as given. ponytail: the head
/// base fee, or 0 before the fee market; a tip oracle comes with the pool's gas-price oracle.
pub struct NodeStats {
    /// Per-method RPC calls, shared with the RPC transports.
    pub rpc_methods: Arc<xone_rpc::method_stats::MethodStats>,
    pub stamp: String,
    pub core: Arc<Core>,
    pub progress: Arc<Progress>,
    pub pool: Arc<PoolShared>,
    pub peers: Peers,
    /// [`crate::Node::draining`]: the node has begun to stop.
    pub draining: crate::lifecycle::Shutdown,
    /// [`crate::Node::internal_stop`]: a service (the disk guard) asked the node to stop.
    pub internal_stop: crate::lifecycle::Shutdown,
    /// A critical worker's unexpected end makes the node not ready.
    pub supervisor: crate::lifecycle::Supervisor,
    /// The disk guard's import gate: closed when free space is below the stop threshold.
    pub gate: crate::diskguard::ImportGate,
    /// The datadir whose apparent size is `xone_storage_bytes`, sampled at most once a minute.
    pub datadir: PathBuf,
    /// Producer timeout and missed-turn counters; zero on a follower.
    pub tallies: Arc<Tallies>,
    /// Last `xone_storage_bytes` sample: (unix seconds, bytes).
    pub storage_sample: Mutex<(u64, u64)>,
    /// A solo `--dev` producer: it never has peers, so `no_peers` does not apply.
    pub solo: bool,
    /// Latched once the node first stops syncing with a peer (or at once for a solo `--dev`
    /// producer): Besu's `isInitialSyncPhaseDone`, its `initialSync` readiness check.
    pub initial_sync: std::sync::atomic::AtomicBool,
}

/// RLP length of the block as `eth_getBlockByNumber` reports it as `size` (geth `Block.Size`):
/// the same encoding `services::rpc` builds for `BlockView::raw`, including the empty withdrawals
/// list a datadir initialised earlier lacks for a Shanghai genesis.
fn block_size(header: &xone_primitives::Header, body: &xone_consensus::verify::Body) -> u64 {
    let withdrawals = match &body.withdrawals {
        Some(w) => Some(w.clone()),
        None if header.withdrawals_hash.is_some() => Some(Vec::new()),
        None => None,
    };
    let raw = alloy_rlp::encode(xone_net::eth::Block {
        header: header.clone(),
        transactions: body.transactions.iter().map(super::to_wire).collect(),
        uncles: body.uncles.clone(),
        withdrawals: withdrawals.map(|w| w.into_iter().map(xone_net::eth::Raw).collect()),
    });
    raw.len() as u64
}

fn info(s: &Stored) -> BlockInfo {
    let h = &s.header;
    BlockInfo {
        number: h.number,
        hash: s.hash.0,
        parent_hash: h.parent_hash.0,
        timestamp: h.timestamp,
        miner: s.miner.0 .0,
        gas_used: h.gas_used,
        gas_limit: h.gas_limit,
        difficulty: u64::try_from(h.difficulty).unwrap_or(u64::MAX),
        tx_hashes: s
            .body
            .transactions
            .iter()
            .map(|t| xone_executor::tx::tx_hash(t).0)
            .collect(),
        tx_root: h.tx_root.0,
        state_root: h.state_root.0,
        size: block_size(h, &s.body),
    }
}

impl ChainStats for NodeStats {
    fn head(&self) -> Option<BlockInfo> {
        Some(info(self.core.hist.read().tip()))
    }

    fn block(&self, number: u64) -> Option<BlockInfo> {
        let (mut i, in_memory, hash, header) = {
            let g = self.core.hist.read();
            let s = g.at(number)?;
            (info(s), g.in_memory(number), s.hash, s.header.clone())
        };
        if !in_memory {
            // below the memory window the history keeps no body, so read it from the store
            let (body, _) = self.core.records(number, hash)?;
            i.tx_hashes = body
                .transactions
                .iter()
                .map(|t| xone_executor::tx::tx_hash(t).0)
                .collect();
            i.size = block_size(&header, &body);
        }
        Some(i)
    }

    /// As `eth_syncing`: behind a known higher block, or a connected peer has not yet
    /// shown an empty continuation at our head. Without peers a node is not syncing; readiness
    /// reports that as `no_peers` instead.
    fn syncing(&self) -> bool {
        syncing_of(
            self.core.head().0,
            self.progress
                .highest
                .load(Relaxed)
                .max(self.core.engine_target()),
            self.peer_count(),
            self.progress.confirmed.load(Relaxed),
        )
    }

    fn gas_price(&self) -> u64 {
        let g = self.core.hist.read();
        g.tip()
            .header
            .base_fee
            .and_then(|f| u64::try_from(f).ok())
            .unwrap_or(0)
    }

    fn pending_txs(&self) -> usize {
        self.pool.pending_count()
    }

    /// A follower never seals.
    fn signer(&self) -> Option<[u8; 20]> {
        None
    }
}

/// The parts of the metrics snapshot this node knows; the rest stays zero until its source is wired.
impl MetricsSource for NodeStats {
    fn snapshot(&self) -> Snapshot {
        let logs = crate::observe::logs::installed()
            .map(|l| l.counters())
            .unwrap_or((0, 0));
        self.core.sample_trie_cache();
        let peer_list = self.peers.snapshot();
        let (number, timestamp) = {
            let g = self.core.hist.read();
            let t = g.tip();
            (t.header.number, t.header.timestamp)
        };
        Snapshot {
            version: self.stamp.clone(),
            head_number: Some(number),
            stages: {
                use crate::observe::metrics::{stage_gauges, written_stages};
                use xone_sync::store::Stage;
                #[allow(
                    clippy::manual_unwrap_or_default,
                    reason = "clippy.toml bans Option::unwrap_or_default"
                )]
                if let Some(gauges) = self.core.chain.try_with_store(|s| {
                    let ckpts: Vec<_> = Stage::ALL
                        .iter()
                        .map(|st| (st.name(), s.checkpoint(*st)))
                        .collect();
                    written_stages(stage_gauges(&ckpts, number))
                }) {
                    gauges
                } else {
                    Vec::new()
                }
            },
            head_timestamp: timestamp,
            now: super::core::now(),
            syncing: self.syncing(),
            initial_sync_pending: !self.initial_sync_done(),
            paused: self.gate.paused(),
            no_peers: !self.solo && self.peer_count() == 0,
            peers: self.peer_count() as u64, // ponytail: usize is u64 here
            peers_required_block_refused_total: self.peers.required_refused(),
            txpool_blob_bytes: self
                .core
                .spec
                .ethereum_rules
                .then(|| self.pool.blob_bytes()),
            peer_clients: {
                let mut c = [0; xone_net::peers::meter::CLIENTS.len()];
                for p in &peer_list {
                    c[xone_net::peers::meter::client_family(&p.name)] += 1;
                }
                c
            },
            peers_by_transport: self.peers.transport_counts(),
            rlpx_mode: xone_net::rlpx::pq_mode(),
            peers_by_direction: crate::observe::metrics::peer_directions(
                peer_list.iter().map(|p| p.inbound),
            ),
            peer_subnets: crate::observe::metrics::peer_subnets(
                peer_list.iter().filter_map(|p| p.remote).map(|a| a.ip()),
            ),
            logs_range: self.rpc_methods.logs_range_snapshot(),
            reorgs: crate::observe::metrics::REORGS.snapshot(),
            binary_sha256: crate::observe::metrics::BINARY_SHA256.get().cloned(),
            config_sha256: crate::observe::metrics::CONFIG_SHA256.get().cloned(),
            peers_by_asn: self
                .peers
                .asmap_loaded()
                .then(|| crate::observe::metrics::peers_by_asn(peer_list.iter().map(|p| p.asn))),
            db_readers: self
                .core
                .chain
                .try_with_store(xone_sync::store::Store::readers)
                .flatten(),
            #[allow(
                clippy::manual_unwrap_or_default,
                reason = "clippy.toml bans Option::unwrap_or_default"
            )]
            db_tables: match self
                .core
                .chain
                .try_with_store(xone_sync::store::Store::table_stats)
                .flatten()
            {
                Some(t) => t,
                None => Vec::new(),
            },
            db_commits: xone_db::mdbx::commit_stats::get(),
            sync_timing: xone_sync::timing::get(),
            caches: {
                let (rec, hit) = xone_primitives::signer_cache::stats();
                let (ph, pm) = xone_evm::precompiles::result_cache::stats();
                vec![
                    ("signer_recovery", hit, rec),
                    ("precompile_results", ph, pm),
                ]
            },
            p2p: self.peers.meter(),
            disc: self.peers.disc_meter().snapshot(),
            txpool_pending: self.pending_txs() as u64,
            txpool_dropped: self.pool.drops.get(),
            // ADR-005: a latched durability fault (a failed sync, a degraded store) or a closed
            // import gate is never ready; it clears only through the store's recovery path.
            degraded: matches!(
                self.core
                    .chain
                    .try_with_store(xone_sync::store::Store::durability),
                Some(xone_db::Durability::Degraded(_))
            ) || self.gate.guarded()
                // a critical worker ended: not ready from that moment, before the stop begins
                || self.supervisor.is_faulted(),
            shutting_down: self.draining.is_requested() || self.internal_stop.is_requested(),
            blocks_imported_total: self.core.imported.load(Relaxed),
            slow_blocks_total: self.core.slow_blocks.load(Relaxed),
            engine: self.core.engine_tallies.snapshot(),
            import: self.core.import_tallies.snapshot(),
            hegota: self
                .core
                .spec
                .time_fork("bogota")
                .is_some()
                .then(crate::observe::metrics::HegotaCounts::read),
            witness: crate::observe::metrics::WITNESS_TALLIES.snapshot(),
            bal: crate::observe::metrics::BalCounts::now(),
            shadow: crate::observe::metrics::SHADOW_TALLIES.snapshot(),
            invalid_block_dumps_dropped_total: self.core.invalid_dropped.0.load(Relaxed),
            process: crate::observe::process::sample(),
            rpc_methods: self.rpc_methods.snapshot(),
            // live handler counts per bounded class (C0 is unbounded and not listed)
            rpc_in_flight: {
                let f = self.rpc_methods.in_flight();
                vec![("c1", f[1]), ("c2", f[2]), ("c3", f[3])]
            },
            rpc_unknown_total: self.rpc_methods.unknown(),
            timeouts_total: self.tallies.timeouts_total.load(Relaxed),
            missed_eligible_turns_total: self.tallies.missed_eligible_turns_total.load(Relaxed),
            forensics_proofs_total: self.tallies.forensics_proofs_total.load(Relaxed),
            built: self.tallies.built_totals(),
            storage_bytes: self.storage_bytes(),
            log_suppressed_lines_total: logs.0,
            log_dropped_lines_total: logs.1,
            queues: {
                let m = self.peers.meter();
                let mut q = vec![
                    QueueStat {
                        id: "Q12",
                        depth: self.rpc_methods.http_waiting(),
                        overflow_total: 0,
                    },
                    QueueStat {
                        id: "Q1",
                        depth: 0,
                        overflow_total: m.in_queue_full,
                    },
                    QueueStat {
                        id: "out",
                        depth: 0,
                        overflow_total: m.out_queue_full,
                    },
                ];
                if logs.1 > 0 || logs.0 > 0 {
                    q.push(QueueStat {
                        id: "Q17",
                        depth: 0,
                        overflow_total: logs.1,
                    });
                }
                q
            },
            ..Snapshot::default()
        }
    }
}

impl NodeStats {
    /// Whether the initial sync is done (latched): a solo producer at once, else the first time
    /// a connected peer leaves the node not syncing by the `eth_syncing` rule.
    pub fn initial_sync_done(&self) -> bool {
        if self.initial_sync.load(Relaxed) {
            return true;
        }
        let done = initial_sync_reached(self.solo, self.peer_count(), self.syncing());
        if done {
            self.initial_sync.store(true, Relaxed);
        }
        done
    }
    /// Apparent bytes under the datadir, refreshed at most once a minute.
    fn storage_bytes(&self) -> u64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut g = self
            .storage_sample
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now.saturating_sub(g.0) < 60 && g.0 != 0 {
            return g.1;
        }
        let bytes = dir_size(&self.datadir);
        *g = (now, bytes);
        bytes
    }
}

/// Apparent size of a directory tree (file lengths). Symlinks are not followed.
pub fn dir_size(root: &Path) -> u64 {
    fn walk(p: &Path, budget: &mut u32) -> u64 {
        if *budget == 0 {
            return 0;
        }
        *budget -= 1;
        let mut n: u64 = 0;
        let Ok(rd) = std::fs::read_dir(p) else {
            return 0;
        };
        for e in rd.flatten() {
            let path = e.path();
            let Ok(meta) = e.metadata() else { continue };
            if meta.is_dir() && !meta.file_type().is_symlink() {
                n = n.saturating_add(walk(&path, budget));
            } else if meta.is_file() {
                n = n.saturating_add(meta.len());
            }
        }
        n
    }
    walk(root, &mut 1_000_000)
}

impl PeerStats for NodeStats {
    fn peer_count(&self) -> usize {
        self.peers.peer_count()
    }
    #[cfg(feature = "pq-devnet")]
    fn transport_counts(&self) -> (u64, u64) {
        self.peers.transport_counts()
    }
}

#[cfg(test)]
mod tests {
    use super::dir_size;
    use crate::observe::metrics::{encode, Tallies};
    use std::sync::atomic::Ordering::Relaxed;

    #[test]
    fn dir_size_counts_file_bytes() {
        let dir = std::env::temp_dir().join(format!("xone-stats-sz-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a"), vec![0u8; 100]).unwrap();
        std::fs::write(dir.join("sub").join("b"), vec![0u8; 50]).unwrap();
        assert_eq!(dir_size(&dir), 150);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tallies_move_the_exported_series() {
        let t = Tallies::default();
        t.timeout();
        t.timeout();
        t.missed_turn();
        t.forensics_proof();
        let s = crate::observe::metrics::Snapshot {
            timeouts_total: t.timeouts_total.load(Relaxed),
            missed_eligible_turns_total: t.missed_eligible_turns_total.load(Relaxed),
            forensics_proofs_total: t.forensics_proofs_total.load(Relaxed),
            storage_bytes: 42,
            log_dropped_lines_total: 3,
            log_suppressed_lines_total: 4,
            queues: vec![crate::observe::metrics::QueueStat {
                id: "Q17",
                depth: 0,
                overflow_total: 3,
            }],
            ..crate::observe::metrics::Snapshot::default()
        };
        let out = encode(&s);
        assert!(out.contains("xone_timeouts_total 2"), "{out}");
        assert!(out.contains("xone_missed_eligible_turns_total 1"), "{out}");
        assert!(out.contains("xone_forensics_proofs_total 1"), "{out}");
        assert!(out.contains("xone_storage_bytes 42"), "{out}");
        assert!(out.contains("xone_log_dropped_lines_total 3"), "{out}");
        assert!(out.contains("xone_log_suppressed_lines_total 4"), "{out}");
        assert!(
            out.contains("xone_queue_overflow_total{queue=\"Q17\"} 3"),
            "{out}"
        );
    }
}

/// [`NodeStats`]'s syncing rule, the one of `eth_syncing`.
/// Not latched yet: done when solo, or with a peer and not syncing (a peerless node is never
/// "not syncing" in the sense of having caught up).
fn initial_sync_reached(solo: bool, peers: usize, syncing: bool) -> bool {
    solo || (peers > 0 && !syncing)
}

fn syncing_of(head: u64, highest: u64, peers: usize, confirmed: bool) -> bool {
    head < highest || (peers > 0 && !confirmed)
}

#[cfg(test)]
mod syncing_tests {
    use super::syncing_of;

    #[test]
    fn the_initial_sync_needs_a_peer_unless_solo() {
        use super::initial_sync_reached;
        assert!(initial_sync_reached(true, 0, false));
        assert!(!initial_sync_reached(false, 0, false), "peerless at start");
        assert!(!initial_sync_reached(false, 3, true), "still syncing");
        assert!(initial_sync_reached(false, 3, false));
    }

    #[test]
    fn a_peerless_node_is_not_syncing_and_a_peer_must_confirm() {
        assert!(
            !syncing_of(10, 0, 0, false),
            "no peers, nothing higher known"
        );
        assert!(
            syncing_of(10, 0, 1, false),
            "a peer has not confirmed our head"
        );
        assert!(!syncing_of(10, 10, 1, true), "confirmed at the tip");
        assert!(syncing_of(10, 20, 0, true), "a higher block is known");
    }

    /// `block_size` is the length of the block RLP that `eth_getBlockByNumber` reports as `size`:
    /// legacy and typed transactions, and the empty withdrawals list of a Shanghai header whose
    /// stored body has none.
    #[test]
    fn block_size_is_the_rlp_length_eth_get_block_reports() {
        use alloy_primitives::Bytes;
        use xone_consensus::verify::Body;
        use xone_primitives::Header;

        let legacy = Bytes::from(vec![0xc5, 0x01, 0x02, 0x03, 0x04, 0x05]);
        let typed = Bytes::from(vec![0x02, 0xc2, 0x01, 0x02]);
        let h = Header {
            number: 9,
            gas_limit: 420_000_000,
            ..Default::default()
        };
        let body = Body {
            transactions: vec![legacy, typed],
            uncles: vec![],
            withdrawals: None,
        };
        assert_eq!(
            super::block_size(&h, &body),
            xone_sync::export::encode_block(&h, &body).len() as u64
        );
        let shanghai = Header {
            withdrawals_hash: Some(alloy_primitives::B256::repeat_byte(0x56)),
            ..h.clone()
        };
        let stored_shanghai = Body {
            withdrawals: Some(Vec::new()),
            ..body.clone()
        };
        assert_eq!(
            super::block_size(&shanghai, &body),
            xone_sync::export::encode_block(&shanghai, &stored_shanghai).len() as u64
        );
        let stored_empty = Body {
            withdrawals: Some(Vec::new()),
            ..body.clone()
        };
        assert_eq!(
            super::block_size(&shanghai, &body),
            super::block_size(&shanghai, &stored_empty)
        );
    }
}
