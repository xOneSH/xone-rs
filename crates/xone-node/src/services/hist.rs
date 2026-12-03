//! What the executor and the header verifier read about the blocks below the one they work on, and
//! what the RPC serves of them: the canonical chain with its bodies, receipts, sign transactions,
//! deployed code, V1 snapshots, V2 gap pools and epoch switches. It is the logic of the replay
//! harness's `chain.rs` plus the V2 context, kept by the node itself and never read from a peer.
//!
//! Memory is bounded by a window, not by the chain: headers, seals and sign transactions of the last
//! [`window_of`] blocks (eight epochs, above the deepest consensus read), bodies and receipts of the
//! last [`MEMORY_WINDOW`]. Below the window a header, a canonical hash or a number is read from the
//! store ([`Src`], without the store's lock), a transaction location from `TxLookup`, an epoch switch
//! from `ConsensusEpoch` (all of them are also in memory, 56 bytes an epoch) and a gap pool from
//! `ConsensusSnapshot`. Sign transactions are kept for the window only: a read below it is `None`,
//! which the consensus code turns into its typed `Missing` error, never into an empty list.
//!
//! ponytail: one canonical chain, the parent of a block must be the tip. A block on a side branch is
//! refused by the executor (`InsertError::Exec`), so no reorg ever reaches the store. A
//! branch-aware reader replaces it.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, VecDeque},
};

use alloy_primitives::{Address, Bytes, B256, U256};
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::{
    chain::{BlockReader, HeaderView, PenaltyHistory, SignTx},
    v1::{
        checkpoint::{self, addresses, masternodes_of},
        penalty::{creator_penalties, penalty_era},
        snapshot::Snapshot,
    },
    v2::{
        self,
        epoch_switch::{self, SwitchQuery},
        gap_snapshot::{self, SnapshotV2},
        subnet_snapshot::{self, SnapshotStore, SubnetSnapshot},
    },
    verify::{Body, Context, HeaderError, V1Context, V2Context},
};
use xone_db::{mdbx::T, segments::OsDir};
use xone_executor::{code_cache::CodeCache, Env};
use xone_primitives::{Header, WideBalance};
use xone_state::{system_contracts::validator_0x88 as v88, StateRead};
use xone_sync::mdbx::StoreReader;

/// The store read below the window.
pub type Src = StoreReader<OsDir>;

/// Blocks at the tip whose bodies and receipts the history keeps in memory, as geth's `TriesInMemory`
/// (`core/state/statedb.go:47`): on a chain of 10,000-transaction blocks each one costs megabytes.
/// Older bodies and receipts are read from the store (`Core::records`).
pub const MEMORY_WINDOW: u64 = 128;

/// Epochs of headers and sign transactions kept in memory. The deepest consensus read is five epoch
/// switches back (the V2 penalty of `TIPUpgradePenalty` with Apothem's `limitPenaltyEpoch` 5) or five
/// epochs of blocks (the V1 penalty, `LIMIT_PENALTY_EPOCH + 1`); an epoch holds at most `epoch`
/// blocks (`xone_sync::bootstrap::retention`). `tests::window_covers_every_rule` checks it against
/// the derived retention of every network.
pub const EPOCHS_IN_MEMORY: u64 = 8;

/// Blocks whose headers and sign transactions the history keeps in memory.
pub fn window_of(spec: &ChainSpec) -> u64 {
    (EPOCHS_IN_MEMORY * spec.xdpos.epoch).max(MEMORY_WINDOW)
}

/// `ConsensusEpoch` row of a V2 epoch switch: hash, round u64 BE, epoch u64 BE.
pub fn switch_row(w: &Switch) -> Vec<u8> {
    [&w.hash[..], &w.round.to_be_bytes(), &w.epoch.to_be_bytes()].concat()
}

pub fn switch_of_row(number: u64, b: &[u8]) -> Option<Switch> {
    Some(Switch {
        number,
        hash: B256::from_slice(b.get(..32)?),
        round: u64::from_be_bytes(b.get(32..40)?.try_into().ok()?),
        epoch: u64::from_be_bytes(b.get(40..48)?.try_into().ok()?),
    })
}

/// `ConsensusSnapshot` row of a V2 gap pool: the candidates, 20 bytes each.
pub fn gap_row(g: &SnapshotV2) -> Vec<u8> {
    g.candidates.iter().flat_map(|a| a.0 .0).collect()
}

/// A stored gap pool. A row with no candidate is not a pool: it reads as missing, the same as no row, so
/// a damaged or truncated row cannot become an empty pool that refuses every vote and timeout of its
/// epoch and is never replaced (CertiK XDC-35). `gap_snapshot::build` never writes one.
pub(crate) fn gap_of_row(number: u64, b: &[u8]) -> Option<SnapshotV2> {
    (!b.is_empty() && b.len().is_multiple_of(20)).then(|| SnapshotV2 {
        number,
        candidates: b.chunks(20).map(Address::from_slice).collect(),
    })
}

#[derive(Clone)]
pub struct Stored {
    pub hash: B256,
    pub header: Header,
    /// The seal signer (V1) or the coinbase (V2); zero for the genesis block.
    pub miner: Address,
    pub signs: Vec<SignTx>,
    pub body: Body,
    pub receipts: Vec<Bytes>,
}

/// An epoch switch block of V2 (the V1 switch block included, it opens the first V2 epoch).
#[derive(Debug, Clone)]
pub struct Switch {
    pub number: u64,
    pub hash: B256,
    pub round: u64,
    pub epoch: u64,
}

pub struct HistInner {
    pub spec: ChainSpec,
    /// The canonical blocks from number `base` to the tip, consecutive, at most `window` of them.
    pub base: u64,
    pub blocks: VecDeque<Stored>,
    /// [`window_of`] the spec; a test may set a smaller one.
    pub window: u64,
    /// The store, for what is below the window. `None` in a history that is not over a store.
    pub src: Option<Src>,
    pub codes: BTreeMap<B256, Bytes>,
    /// Accounts above 2^256 in the state of the tip, kept in step with every committed diff.
    pub wide: BTreeMap<Address, WideBalance>,
    /// Per block, the accounts above 2^256 it changed with their value before it (`None`: not wide
    /// before), for [`HistInner::pop_to`] to restore. Blocks without such a change have no entry.
    pub wide_undo: BTreeMap<u64, Vec<(Address, Option<WideBalance>)>>,
    /// The first block pushed by this history: from it on every block has its undo recorded. The
    /// blocks below came from the store with the wide accounts of the tip only.
    pub undo_from: Option<u64>,
    /// V1 snapshots after each of the last [`MEMORY_WINDOW`] blocks.
    pub snaps: BTreeMap<u64, Snapshot>,
    /// V2 candidate pools by gap block number, inside the window; every one is in `ConsensusSnapshot`.
    pub gaps: BTreeMap<u64, SnapshotV2>,
    /// Every V2 epoch switch of the chain (`ConsensusEpoch`).
    pub switches: Vec<Switch>,
    /// Total difficulty of the tip: the rank that peers see in our Status.
    pub td: U256,
    /// Analysed bytecode across blocks (and `eth_call`s).
    pub code_cache: CodeCache,
    /// `--dev.fork` source, for code hashes fetched while serving a pinned remote state.
    pub fork: Option<std::sync::Arc<crate::fork::Fork>>,
    /// Official XDC-Subnet gap snapshots, keyed by gap-block hash. Empty on
    /// mainnet and Apothem: nothing is written when `spec.xdpos.subnet` is false,
    /// and the packed `ConsensusSnapshot` rows are unchanged.
    pub subnet_snaps: SnapshotStore,
}

/// geth `XDPoS.IsEpochSwitch` (`consensus/XDPoS/xdpos_api.go:228-235`) at or below the V2 switch block, which
/// the V2 reward walks with (`eth/hooks/engine_v2_hooks.go:688-718`): a multiple of the epoch, **the genesis
/// block included** (`0 % Epoch == 0`). On a chain whose V2 switch is at its first checkpoint the walk of the
/// first V2 reward ends there: the window is `1..=switch - 1` and its masternodes are the genesis list.
fn v1_epoch_switch(number: u64, switch_block: u64, epoch: u64) -> bool {
    number <= switch_block && number.is_multiple_of(epoch)
}

impl BlockReader for HistInner {
    fn header(&self, hash: B256, number: u64) -> Option<HeaderView> {
        let (parent_hash, miner) = match self.at(number) {
            Some(s) => (s.hash == hash).then_some((s.header.parent_hash, s.miner))?,
            None => {
                let h = self.header_at(number)?;
                (h.hash() == hash).then_some(())?;
                (h.parent_hash, super::core::miner_of(&self.spec, &h).ok()?)
            }
        };
        Some(HeaderView {
            number,
            hash,
            parent_hash,
            miner,
            epoch_switch: self.switches.iter().any(|w| w.hash == hash)
                || self.spec.xdpos.subnet && self.spec.xdpos.is_subnet_epoch_switch(number)
                || self.v2_cfg().is_some_and(|v| {
                    v1_epoch_switch(number, v.switch_block, self.spec.xdpos.epoch)
                }),
        })
    }
    fn sign_txs(&self, hash: B256, number: u64) -> Option<Vec<SignTx>> {
        let s = self.at(number)?;
        (s.hash == hash).then(|| s.signs.clone())
    }
}

impl PenaltyHistory for HistInner {
    fn penalties(&self, hash: B256, back: usize) -> Option<Vec<Address>> {
        let number = self.number_of(hash)?;
        let at = self.switches.iter().rposition(|w| w.number <= number)?;
        // Canonical looks the switch up by epoch NUMBER (`epochNum - back`): an epoch that had no switch
        // block (a whole epoch of missed rounds) has an empty list, it is not the next older switch.
        let cur = &self.switches[at];
        let want = cur.epoch.wrapping_sub(back as u64);
        match self.switches.iter().find(|w| w.epoch == want) {
            // Canonical `binarySearchBlockByEpochNumber(start = switch - epoch * back, end = switch - 1)`
            // never reads `end`, and a `start` that underflows skips the search: either way the lookup
            // fails and gives an empty list (`engine_v2/engine.go` `GetPreviousPenaltyByHash`).
            Some(w)
                if back > 0
                    && (w.number + 1 == cur.number
                        || cur.number < self.spec.xdpos.epoch.saturating_mul(back as u64)) =>
            {
                Some(vec![])
            }
            Some(w) => Some(self.switch_penalties(w.number)),
            // Older than every kept switch: the data is gone, not skipped.
            None if self.switches.first().is_none_or(|f| want < f.epoch) => None,
            None => Some(vec![]),
        }
    }
}

impl Env for HistInner {
    fn as_sync(&self) -> Option<&(dyn Env + Sync)> {
        Some(self)
    }
    fn hash_of(&self, number: u64) -> Option<B256> {
        self.hash_at(number)
    }
    fn masternodes_at(&self, checkpoint: u64) -> Option<Vec<Address>> {
        self.list_at(checkpoint)
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        self.wide.iter().map(|(a, w)| (*a, w.clone())).collect()
    }
    fn code(&self, hash: B256) -> Option<Bytes> {
        if let Some(c) = self.codes.get(&hash) {
            return Some(c.clone());
        }
        if let Some(c) = self.fork.as_ref().and_then(|f| f.code(hash)) {
            return Some(c);
        }
        self.src.as_ref()?.code(hash).ok().flatten()
    }
    fn analysis(&self, hash: B256) -> Option<Bytes> {
        self.src.as_ref()?.analysis(hash).ok().flatten()
    }
    /// The standby candidates of the epoch that switch block `switch` opens: its gap pool less the
    /// switch's masternodes and penalties (the replay harness's `Chain::standby_pool`).
    fn standby_pool(&self, switch: u64) -> Option<Vec<Address>> {
        let h = self.header_at(switch)?;
        let x = &self.spec.xdpos;
        let pool = self.gap(gap_snapshot::gap_number(switch, x.epoch, x.gap).ok()?)?;
        Some(gap_snapshot::standby(
            &pool.candidates,
            &self.list_at(switch)?,
            &addresses(&h.penalties),
        ))
    }
    /// The base fee burnt by block `number`: base fee times gas used.
    fn burn(&self, number: u64) -> Option<alloy_primitives::U256> {
        let h = self.header_at(number)?;
        Some(
            h.base_fee
                .map_or(U256::ZERO, |f| f * U256::from(h.gas_used)),
        )
    }
    fn code_cache(&self) -> Option<&CodeCache> {
        Some(&self.code_cache)
    }
}

fn at_gap(spec: &ChainSpec, n: u64) -> bool {
    let x = &spec.xdpos;
    x.gap != 0 && x.gap <= x.epoch && n % x.epoch == x.epoch - x.gap
}

/// geth `updateM1At` (`core/blockchain.go:3963-3990`) and `UpdateMasternodesV1`
/// (`consensus/XDPoS/xdpos.go:2135-2150`, `:2156-2174`): at a V1 gap block the snapshot's signers
/// become the cap-sorted candidates of 0x88 in that block's state.
pub fn reseed(
    spec: &ChainSpec,
    snap: &mut Snapshot,
    state: &impl StateRead,
    n: u64,
) -> Result<(), String> {
    // Public Ethereum chains have no 0x88 validator contract.
    if spec.ethereum_rules {
        return Ok(());
    }
    let x = &spec.xdpos;
    let v1 = x.v2.as_ref().is_none_or(|v| n <= v.switch_block);
    if !(at_gap(spec, n) && v1) {
        return Ok(());
    }
    let cands: Vec<_> = v88::candidates(state)
        .into_iter()
        .map(|a| (a, v88::candidate_cap(state, a)))
        .collect();
    let tip = match spec.tip_increase_masternodes {
        ForkBlock::At(b) => Some(b),
        _ => None,
    };
    let max = checkpoint::max_masternodes(
        n,
        tip,
        x.v2.as_ref().map(|v| v.switch_block),
        x.max_masternodes_v2,
    );
    snap.reseed(checkpoint::select_candidates(&cands, max).map_err(|e| e.to_string())?);
    Ok(())
}

impl HistInner {
    pub fn tip(&self) -> &Stored {
        // the window always holds the tip
        &self.blocks[self.blocks.len() - 1]
    }

    pub fn tip_number(&self) -> u64 {
        self.base + self.blocks.len() as u64 - 1
    }

    /// Block `number` of the window, `None` below it or above the tip.
    pub fn at(&self, number: u64) -> Option<&Stored> {
        self.blocks
            .get(usize::try_from(number.checked_sub(self.base)?).ok()?)
    }

    /// The canonical header `number`: from the window, else from the store.
    pub fn header_at(&self, number: u64) -> Option<Cow<'_, Header>> {
        if let Some(s) = self.at(number) {
            return Some(Cow::Borrowed(&s.header));
        }
        if number > self.tip_number() {
            return None;
        }
        Some(Cow::Owned(self.src.as_ref()?.header(number).ok()??))
    }

    /// The canonical hash of block `number`: from the window, else from the store.
    pub fn hash_at(&self, number: u64) -> Option<B256> {
        if let Some(s) = self.at(number) {
            return Some(s.hash);
        }
        if number > self.tip_number() {
            return None;
        }
        self.src.as_ref()?.hash(number).ok()?
    }

    /// The number of canonical block `hash`: from the window, else from the store.
    pub fn number_of(&self, hash: B256) -> Option<u64> {
        if let Some(s) = self.by_hash(hash) {
            return Some(s.header.number);
        }
        self.src
            .as_ref()?
            .number(hash)
            .ok()?
            .filter(|n| *n <= self.tip_number())
    }

    /// The canonical header `hash`.
    pub fn header_by_hash(&self, hash: B256) -> Option<Cow<'_, Header>> {
        let n = self.number_of(hash)?;
        // a window slot keeps its hash: no keccak of the header per call
        if let Some(s) = self.at(n) {
            return (s.hash == hash).then_some(Cow::Borrowed(&s.header));
        }
        let h = self.header_at(n)?;
        (h.hash() == hash).then_some(h)
    }

    /// Block number and index of canonical transaction `hash` (`TxLookup`).
    pub fn tx(&self, hash: B256) -> Option<(u64, u32)> {
        self.src
            .as_ref()?
            .tx(hash)
            .ok()?
            .filter(|(n, _)| *n <= self.tip_number())
    }

    /// The gap pool of gap block `number`: from the window, else from `ConsensusSnapshot`.
    /// Store an official subnet gap snapshot. A no-op on a non-subnet chain, so
    /// mainnet and Apothem never grow this map.
    pub fn put_subnet_snap(&mut self, snap: SubnetSnapshot) {
        if self.spec.xdpos.subnet {
            self.subnet_snaps.put(snap);
        }
    }

    /// The subnet snapshot of gap-block `hash`, if this history is a subnet and one was stored.
    pub fn subnet_snap(&self, hash: B256) -> Option<&SubnetSnapshot> {
        self.subnet_snaps.get(hash)
    }

    /// Official `UpdateMasternodes` at a gap block: store NextEpochMasterNodes and
    /// HookPenalty results, keyed by the gap header hash. Mainnet never calls this.
    pub fn record_subnet_gap(&mut self, number: u64, hash: B256) -> Result<(), String> {
        if !self.spec.xdpos.subnet || !self.is_gap_block(number) {
            return Ok(());
        }
        let epoch = self.spec.xdpos.epoch;
        let prev_hash = self
            .subnet_snap_hash(number)
            .ok_or_else(|| format!("subnet snapshot parent of gap {number} is missing"))?;
        let candidates = self
            .subnet_snap(prev_hash)
            .map(|s| s.next_masters.clone())
            .ok_or_else(|| format!("subnet snapshot {prev_hash} is missing"))?;
        let stop = if number <= epoch {
            1
        } else {
            number.saturating_sub(epoch)
        };
        let mut walk = Vec::new();
        let mut recent = Vec::new();
        // Official `HookPenalty`: sign transactions of the walk blocks from `gap - 150 + 1` up
        // release their senders from the penalties.
        let from = (number + 1).saturating_sub(xone_consensus::chain::RANGE_RETURN_SIGNER as u64);
        let mut at = number.saturating_sub(1);
        let mut cur = self
            .header_at(number)
            .ok_or_else(|| format!("gap header {number} is missing"))?
            .parent_hash;
        loop {
            let h = self
                .header_at(at)
                .ok_or_else(|| format!("header {at} is missing for the penalty walk"))?;
            if h.hash() != cur {
                return Err(format!("header {at} is not the parent chain of the gap"));
            }
            let masters = self
                .subnet_snap_at(&h)
                .map(|s| s.validators())
                .unwrap_or_default();
            if at >= from {
                recent.push((at, cur));
            }
            walk.push(subnet_snapshot::MinedBlock {
                number: at,
                coinbase: h.coinbase,
                penalties: addresses(&h.penalties),
                masternodes: masters,
            });
            if at <= stop.saturating_sub(1) || at == 0 {
                break;
            }
            cur = h.parent_hash;
            at -= 1;
        }
        recent.reverse();
        let mut signed = xone_consensus::penalty::comeback::Tally::new(false);
        xone_consensus::penalty::comeback::scan(self, &recent, &mut signed)
            .map_err(|e| format!("subnet comeback scan at gap {number}: {e}"))?;
        let comebacks: BTreeSet<Address> = signed.counts.into_keys().collect();
        let pens = subnet_snapshot::penalties_at_gap(
            &walk,
            number,
            epoch,
            subnet_snapshot::SUBNET_MIN_MINER_BLOCKS,
            &comebacks,
        );
        self.put_subnet_snap(SubnetSnapshot::new(number, hash, candidates, pens));
        Ok(())
    }

    fn gap(&self, number: u64) -> Option<Cow<'_, SnapshotV2>> {
        if let Some(g) = self.gaps.get(&number) {
            return Some(Cow::Borrowed(g));
        }
        let row = self
            .src
            .as_ref()?
            .row(T::ConsensusSnapshot, number)
            .ok()??;
        gap_of_row(number, &row).map(Cow::Owned)
    }

    /// Minimal mode: drops what the store dropped. Headers below `headers_from` go, bodies and
    /// receipts below `records_from` are cleared (the RPC refuses them by class, `Held`), the V1
    /// snapshots and the transaction index follow, gap pools below `gaps_from` go, and so do the
    /// switches below the last one at or under `headers_from` (the epoch of the first header).
    pub fn prune(
        &mut self,
        headers_from: u64,
        bodies_from: u64,
        receipts_from: u64,
        gaps_from: u64,
    ) {
        let drop = usize::try_from(headers_from.saturating_sub(self.base)).unwrap_or(usize::MAX);
        let drop = drop.min(self.blocks.len().saturating_sub(1));
        self.blocks.drain(..drop);
        self.base += drop as u64;
        let base = self.base;
        for b in self.blocks.iter_mut() {
            if b.header.number < bodies_from {
                b.body = Body::default();
                b.signs.clear();
            }
            if b.header.number < receipts_from {
                b.receipts.clear();
            }
        }
        self.snaps = self.snaps.split_off(&base);
        self.gaps = self.gaps.split_off(&gaps_from);
        let keep = self
            .switches
            .iter()
            .rposition(|w| w.number <= base)
            .unwrap_or(0);
        self.switches.drain(..keep);
    }

    /// Block `hash` of the window.
    pub fn by_hash(&self, hash: B256) -> Option<&Stored> {
        // ponytail: linear in the window (eight epochs); below it [`HistInner::number_of`] reads
        // `HeaderNumbers`
        self.blocks.iter().rev().find(|b| b.hash == hash)
    }

    /// The masternode list a checkpoint or epoch-switch header carries (geth
    /// `GetMasternodesFromEpochSwitchHeader`, `engine_v2/engine.go:1656-1705`): `extraData` up to and
    /// including the V2 switch block, `validators` above it.
    fn list_at(&self, number: u64) -> Option<Vec<Address>> {
        let h = self.header_at(number)?;
        if h.ethereum_layout {
            Some(Vec::new())
        } else if self.v2_cfg().is_none_or(|v| number <= v.switch_block) {
            masternodes_of(&h.extra_data).ok()
        } else {
            Some(addresses(&h.validators))
        }
    }

    /// A V2 block at the height of the tip whose parent is the tip's parent (geth `keepsV2Head`: a sibling is stored
    /// beside the head, not instead of it).
    pub fn is_head_sibling(&self, header: &Header) -> bool {
        let t = self.tip();
        header.number == t.header.number
            && header.parent_hash == t.header.parent_hash
            && header.hash() != t.hash
            && self
                .v2_cfg()
                .is_some_and(|v| header.number > v.switch_block)
    }

    fn v2_cfg(&self) -> Option<&xone_chainspec::V2> {
        self.spec.xdpos.v2.as_ref()
    }

    /// geth `GetMasternodesWithParents` (`consensus/XDPoS/xdpos.go:2062-2083`): the list of the epoch
    /// of block `x`, from its checkpoint header; `own` is `x`'s header when it is not stored yet.
    fn epoch_list(&self, x: u64, own: &Header) -> Result<Vec<Address>, String> {
        let cp = x - x % self.spec.xdpos.epoch;
        let h = if cp == x && x == own.number {
            Cow::Borrowed(own)
        } else {
            self.header_at(cp).ok_or(format!("no checkpoint {cp}"))?
        };
        if h.ethereum_layout {
            // Ethereum headers have no XDPoS vanity+seal.
            return Ok(Vec::new());
        }
        masternodes_of(&h.extra_data).map_err(|e| e.to_string())
    }

    /// The list a V1 checkpoint must carry: the snapshot's signers minus the penalties of this
    /// epoch and of the previous `LIMIT_PENALTY_EPOCH` checkpoints (geth `checkSignersOnCheckpoint`,
    /// `consensus/XDPoS/xdpos.go:1014-1062`; canonical `engine_v1/engine.go:300-345`). A penalised
    /// masternode is a signer of the snapshot but not of the list (mainnet 469,800 drops
    /// 0xa0caec45...3b74).
    ///
    /// ponytail: this epoch's penalties are read from the header, which is geth's own fallback when
    /// it cannot compute them (`ErrPenaltyDataUnavailable`, `xdpos.go:1029-1037`); computing them
    /// before TIPSigning needs the 0x89 state, which this context does not hold. Compute and compare
    /// them when the executor feeds the V1 sign counts to the verifier.
    fn checkpoint_signers(&self, header: &Header, snap: &Snapshot) -> Result<Vec<Address>, String> {
        let (n, epoch) = (header.number, self.spec.xdpos.epoch);
        if n % epoch != 0 {
            return Ok(snap.get_signers()); // not read: only a checkpoint is checked against it
        }
        // F-2026-19621: geth refuses a checkpoint whose `Penalties` differ from the computed list
        // (`errInvalidCheckpointPenalties`, `xdpos.go:1069-1079`), except on a pinned block or where the
        // data is missing. The creator part of the list is computed here; the comebacks are not.
        if !checkpoint::is_ignore_signer_check_block(self.spec.chain_id, n) {
            let eff = &self.spec.effective;
            let era = penalty_era(eff.tip_signing.is_active(n), eff.tip_randomize.is_active(n));
            let tip2019 = match eff.tip2019 {
                ForkBlock::At(b) => b,
                _ => u64::MAX,
            };
            let prev = self.epoch_list(n - 1, header)?;
            let creator = |i: u64| match self.at(i) {
                Some(s) => Some(s.miner),
                None => super::core::miner_of(&self.spec, &*self.header_at(i)?).ok(),
            };
            if let Some(c) = creator_penalties(era, n, epoch, tip2019, &prev, creator) {
                checkpoint::verify_penalties_cover(&header.penalties, &c)
                    .map_err(|e| e.to_string())?;
            }
        }
        // geth skips a checkpoint it cannot find (`removePenaltiesFromBlock`, `xdpos.go:2543-2550`)
        let earlier = (1..=checkpoint::LIMIT_PENALTY_EPOCH)
            .filter_map(|i| n.checked_sub(epoch * i).filter(|k| *k > 0))
            .map(|k| {
                (
                    k,
                    self.header_at(k)
                        .map_or(vec![], |h| addresses(&h.penalties)),
                )
            })
            .collect();
        checkpoint::checkpoint_signers(
            &snap.get_signers(),
            n,
            epoch,
            &addresses(&header.penalties),
            &earlier,
        )
        .map_err(|e| e.to_string())
    }

    /// The header verifier's V1 inputs for `header`, whose parent is the tip.
    fn v1_context(&self, header: &Header, snap: &Snapshot) -> Result<Context, String> {
        let n = header.number;
        let cp = n - n % self.spec.xdpos.epoch;
        let checkpoint = if cp != n {
            Some(
                self.header_at(cp)
                    .ok_or(format!("no checkpoint {cp}"))?
                    .into_owned(),
            )
        } else {
            None
        };
        Ok(Context::V1(Box::new(V1Context {
            masternodes: self.epoch_list(n, header)?,
            parent_masternodes: self.epoch_list(n - 1, header)?,
            signers: snap.get_signers(),
            checkpoint,
            // geth runs the full V1 verification off Apothem (`xdpos.go:1210`, `:1371`)
            checkpoint_signers: if self.spec.chain_id == 51 {
                vec![]
            } else {
                self.checkpoint_signers(header, snap)?
            },
        })))
    }

    fn switch_list(&self, w: &Switch) -> Vec<Address> {
        let Some(h) = self.header_at(w.number) else {
            return vec![];
        };
        if self.v2_cfg().is_some_and(|v| v.switch_block == w.number) {
            masternodes_of(&h.extra_data).unwrap_or_default()
        } else {
            addresses(&h.validators)
        }
    }

    fn switch_penalties(&self, number: u64) -> Vec<Address> {
        self.header_at(number)
            .map(|h| addresses(&h.penalties))
            .unwrap_or_default()
    }

    /// Every epoch switch known: the `ConsensusEpoch` rows below the memory window, then the window's.
    /// The pruner keeps these rows (48 bytes an epoch), so the RPC answers an old epoch.
    // ponytail: reads the whole table (about 6 MB on mainnet) per call; index by epoch if it gets hot.
    pub fn all_switches(&self) -> Vec<Switch> {
        let first = self.switches.first().map_or(u64::MAX, |w| w.number);
        let mut v: Vec<Switch> = self
            .src
            .as_ref()
            .and_then(|s| s.rows(T::ConsensusEpoch).ok())
            .unwrap_or_default()
            .iter()
            .take_while(|(n, _)| *n < first)
            .filter_map(|(n, r)| switch_of_row(*n, r))
            .collect();
        v.extend(self.switches.iter().cloned());
        v
    }

    /// The epoch switch block numbers in `[begin, end]`, both ends included: a ranged read of the
    /// `ConsensusEpoch` rows below the memory window, not [`Self::all_switches`].
    pub fn switch_numbers_between(&self, begin: u64, end: u64) -> Vec<u64> {
        if begin > end {
            return vec![];
        }
        let first = self.switches.first().map_or(u64::MAX, |w| w.number);
        let mut v: Vec<u64> = match &self.src {
            Some(s) if begin < first => s
                .rows_in(
                    T::ConsensusEpoch,
                    begin,
                    Some(end.saturating_add(1).min(first)),
                )
                .unwrap_or_default()
                .iter()
                .filter_map(|(n, r)| switch_of_row(*n, r))
                .map(|w| w.number)
                .collect(),
            _ => vec![],
        };
        v.extend(
            self.switches
                .iter()
                .map(|w| w.number)
                .filter(|n| (begin..=end).contains(n)),
        );
        v
    }

    /// The epoch switch of the epoch that holds block `number` of the tip's chain.
    pub fn switch_of(&self, number: u64) -> Option<&Switch> {
        self.switches.iter().rev().find(|w| w.number <= number)
    }

    fn round_of(&self, h: &Header) -> u64 {
        h.extra_fields_v2().map_or(0, |f| f.round)
    }

    /// The pool of the epoch whose switch block is `number` (geth `getSnapshot`).
    pub fn pool(&self, number: u64) -> Result<SnapshotV2, v2::Error> {
        let (epoch, gap) = (self.spec.xdpos.epoch, self.spec.xdpos.gap);
        let sw = self.v2_cfg().ok_or(v2::Error::NoV2)?.switch_block;
        if gap_snapshot::uses_v1_list(number, epoch, sw)? {
            let h = self.header_at(sw).ok_or(v2::Error::Missing {
                what: "V1 switch block",
                number: sw,
            })?;
            return gap_snapshot::bootstrap(&h.extra_data, sw);
        }
        let g = gap_snapshot::gap_number(number, epoch, gap)?;
        self.gap(g).map(Cow::into_owned).ok_or(v2::Error::Missing {
            what: "gap snapshot",
            number: g,
        })
    }

    fn subnet_snap_hash(&self, number: u64) -> Option<alloy_primitives::B256> {
        let g = subnet_snapshot::snapshot_gap(number, self.spec.xdpos.epoch, self.spec.xdpos.gap)
            .unwrap_or(0);
        if g == 0 {
            self.blocks.front().map(|s| s.hash)
        } else {
            self.header_at(g).map(|h| h.hash())
        }
    }

    fn subnet_snap_at(&self, header: &Header) -> Result<&SubnetSnapshot, HeaderError> {
        let (epoch, gap) = (self.spec.xdpos.epoch, self.spec.xdpos.gap);
        let hash = if subnet_snapshot::is_gap_plus_one(header.number, epoch, gap) {
            header.parent_hash
        } else {
            self.subnet_snap_hash(header.number)
                .ok_or(HeaderError::SwitchDerivation(v2::Error::Missing {
                    what: "subnet snapshot block",
                    number: header.number,
                }))?
        };
        self.subnet_snap(hash)
            .ok_or(HeaderError::SwitchDerivation(v2::Error::Missing {
                what: "subnet snapshot",
                number: header.number,
            }))
    }

    /// Official subnet lists and signing set for `header` on the tip.
    fn subnet_context(&self, header: &Header, parent: &Header) -> Result<Context, HeaderError> {
        let (epoch, gap) = (self.spec.xdpos.epoch, self.spec.xdpos.gap);
        let snap = self.subnet_snap_at(header)?;
        let lists = subnet_snapshot::lists_for(header.number, epoch, gap, Some(snap));
        let masternodes = if subnet_snapshot::is_epoch_switch(header.number, epoch) {
            lists.validators.clone()
        } else {
            snap.validators()
        };
        let parent_masters = if parent.number == 0 {
            None
        } else {
            self.subnet_snap_at(parent).ok().map(|s| s.validators())
        };
        Ok(Context::V2(V2Context {
            masternodes,
            penalties: lists.penalties,
            next_validators: lists.next_validators,
            parent_masternodes: parent_masters,
            parent_epoch_switch: parent.number - (parent.number % epoch.max(1)),
        }))
    }

    /// The V2 inputs for `header` on the tip: the lists of its epoch, or at a switch the lists derived
    /// from the gap pool and the penalty engine, never read from the header being checked.
    fn v2_context(&self, header: &Header, parent: &Header) -> Result<Context, HeaderError> {
        if self.spec.xdpos.subnet {
            return self.subnet_context(header, parent);
        }
        let v2c = self.v2_cfg().ok_or(HeaderError::NoV2Section)?;
        let derr = HeaderError::SwitchDerivation;
        let epoch = self.spec.xdpos.epoch;
        let psw = self
            .switch_of(parent.number)
            .ok_or(derr(v2::Error::Missing {
                what: "epoch switch of the parent",
                number: parent.number,
            }))?;
        let plist = self.switch_list(psw);
        let parent_masternodes = (parent.number != v2c.switch_block).then(|| plist.clone());
        let (is_switch, _) = epoch_switch::of_header(v2c, epoch, header).map_err(derr)?;
        let (masternodes, penalties) = if is_switch {
            let q = SwitchQuery {
                number: header.number,
                parent: header.parent_hash,
                round: self.round_of(header),
                parent_round: self.round_of(parent),
                parent_masternodes: plist,
            };
            let pool = self.pool(header.number).map_err(derr)?;
            let e = epoch_switch::expected(&self.spec, self, &q, &pool).map_err(derr)?;
            (e.validators, e.penalties)
        } else {
            (plist, self.switch_penalties(psw.number))
        };
        Ok(Context::V2(V2Context {
            masternodes,
            penalties,
            next_validators: Vec::new(),
            parent_masternodes,
            parent_epoch_switch: psw.number,
        }))
    }

    /// The verifier context of `header` whose parent is the tip, V1 or V2 by its number.
    pub fn context(
        &self,
        header: &Header,
        parent: &Header,
        snap: Option<&Snapshot>,
    ) -> Result<Context, HeaderError> {
        let n = header.number;
        if self.v2_cfg().is_some_and(|v| n > v.switch_block) {
            return self.v2_context(header, parent);
        }
        let snap = snap.ok_or(HeaderError::UnknownAncestor(n - 1))?;
        self.v1_context(header, snap)
            .map_err(|_| HeaderError::UnknownAncestor(n - 1))
    }

    /// Adds block `s` on the tip, with what its execution produced. Returns the epoch switch it is,
    /// if it is one (the caller stores it with the gap pool).
    pub fn push(
        &mut self,
        s: Stored,
        codes: BTreeMap<B256, Bytes>,
        wide: Vec<(Address, Option<WideBalance>)>,
        snap: Option<Snapshot>,
        gap: Option<SnapshotV2>,
    ) -> Option<Switch> {
        let n = s.header.number;
        let switch = self.index(&s, n);
        self.td += s.header.difficulty;
        self.codes.extend(codes);
        let mut undo = Vec::new();
        for (a, w) in wide {
            let before = self.wide.get(&a).cloned();
            if before != w {
                undo.push((a, before));
            }
            match w {
                Some(w) => self.wide.insert(a, w),
                None => self.wide.remove(&a),
            };
        }
        if !undo.is_empty() {
            self.wide_undo.insert(n, undo);
        }
        self.undo_from.get_or_insert(n);
        if let Some(sn) = snap {
            self.snaps.insert(n, sn);
        }
        if let Some(g) = gap {
            self.gaps.insert(g.number, g);
        }
        self.blocks.push_back(s);
        // the body and receipts that leave the memory window are read from the store from now on
        if let Some(old) = n
            .checked_sub(MEMORY_WINDOW)
            .and_then(|o| usize::try_from(o.checked_sub(self.base)?).ok())
            .and_then(|i| self.blocks.get_mut(i))
        {
            old.body = Body::default();
            old.receipts = Vec::new();
        }
        self.trim();
        switch
    }

    /// Takes the blocks above `number` off the tip, with what they added (epoch switches, snapshots, gap
    /// pools, difficulty), for a branch switch (`Core::adopt`). Returns them, lowest first.
    ///
    /// The accounts above 2^256 go back to their values at `number` through the per-block undo.
    pub fn pop_to(&mut self, number: u64) -> Result<Vec<Stored>, String> {
        self.can_pop_to(number)?;
        let mut out = Vec::new();
        while self.tip_number() > number {
            let Some(s) = self.blocks.pop_back() else {
                break;
            };
            self.td = self.td.saturating_sub(s.header.difficulty);
            // in reverse of `push`: the value before the block
            for (a, before) in self.wide_undo.remove(&s.header.number).unwrap_or_default() {
                match before {
                    Some(w) => self.wide.insert(a, w),
                    None => self.wide.remove(&a),
                };
            }
            out.push(s);
        }
        self.switches.retain(|w| w.number <= number);
        self.snaps.retain(|n, _| *n <= number);
        self.gaps.retain(|n, _| *n <= number);
        out.reverse();
        Ok(out)
    }

    /// Whether [`HistInner::pop_to`] can go back to `number` and the history then verify its child: inside the
    /// window, every popped block's undo of the balances above 2^256 kept (or none held), and for a V1 child the V1 snapshot of `number` in memory (a start
    /// from a state checkpoint holds the checkpoint's snapshot only).
    pub fn can_pop_to(&self, number: u64) -> Result<(), String> {
        if number < self.base || number > self.tip_number() {
            return Err(format!(
                "block {number} is outside the history ({}..={})",
                self.base,
                self.tip_number()
            ));
        }
        // every block taken off needs its undo, unless no account above 2^256 is held at all
        let undone = self
            .undo_from
            .is_some_and(|f| number >= f.saturating_sub(1));
        if !undone && !self.wide.is_empty() {
            return Err(format!(
                "accounts above 2^256 are held and block {} has no undo of them (blocks from {} have)",
                number + 1,
                self.undo_from.map_or_else(|| "none".into(), |f| f.to_string())
            ));
        }
        // Ethereum rules have no XDPoS V1 signer snapshots to restore
        let v1_child =
            !self.spec.ethereum_rules && self.v2_cfg().is_none_or(|v| number < v.switch_block);
        if v1_child && !self.snaps.contains_key(&number) {
            return Err(format!("no V1 snapshot of block {number} in memory"));
        }
        Ok(())
    }

    /// Drops what has left the windows: blocks below `window`, snapshots below [`MEMORY_WINDOW`],
    /// gap pools below `window` (they are in `ConsensusSnapshot`).
    pub fn trim(&mut self) {
        while self.blocks.len() as u64 > self.window.max(1) {
            self.blocks.pop_front();
            self.base += 1;
        }
        let base = self.base;
        while self
            .wide_undo
            .first_key_value()
            .is_some_and(|(k, _)| *k <= base)
        {
            self.wide_undo.pop_first();
        }
        let tip = self.tip_number();
        let snaps_from = tip.saturating_sub(MEMORY_WINDOW);
        while self
            .snaps
            .first_key_value()
            .is_some_and(|(k, _)| *k < snaps_from)
        {
            self.snaps.pop_first();
        }
        let gaps_from = tip.saturating_sub(self.window);
        while self
            .gaps
            .first_key_value()
            .is_some_and(|(k, _)| *k < gaps_from)
        {
            self.gaps.pop_first();
        }
    }

    /// True when block `n`'s body and receipts are in memory; below the window they are in the store
    /// only ([`MEMORY_WINDOW`]).
    pub fn in_memory(&self, n: u64) -> bool {
        n + MEMORY_WINDOW > self.tip_number()
    }

    /// The epoch switch of a block about to be appended, added to `switches`.
    pub fn index(&mut self, s: &Stored, n: u64) -> Option<Switch> {
        let v = self
            .spec
            .xdpos
            .v2
            .as_ref()
            .filter(|v| n >= v.switch_block)?;
        let (is_switch, epoch) = if self.spec.xdpos.subnet {
            epoch_switch::of_header_spec(&self.spec, &s.header).ok()?
        } else {
            epoch_switch::of_header(v, self.spec.xdpos.epoch, &s.header).ok()?
        };
        if !is_switch {
            return None;
        }
        let w = Switch {
            number: n,
            hash: s.hash,
            round: self.round_of(&s.header),
            epoch,
        };
        self.switches.push(w.clone());
        Some(w)
    }

    pub fn is_gap_block(&self, n: u64) -> bool {
        self.v2_cfg().is_some_and(|v| n > v.switch_block) && at_gap(&self.spec, n)
    }

    pub fn switch_masternodes(&self, w: &Switch) -> Vec<Address> {
        self.switch_list(w)
    }

    pub fn switch_pen(&self, w: &Switch) -> Vec<Address> {
        self.switch_penalties(w.number)
    }
}

#[cfg(test)]
mod tests {
    use xone_chainspec::Network;
    use xone_sync::bootstrap::{Class, Retention};

    use super::*;

    /// Canonical `GetPreviousPenaltyByHash` reads the epoch `epochNum - back` by number: a skipped epoch
    /// (no switch block) gives an empty list, not the next older switch (GETH-AUDIT-2066).
    #[test]
    fn audit_2066_penalties_by_epoch_number() {
        let (h, last) = switch_chain(6, &[(1, 5), (3, 6), (6, 8)]);
        let a = |b: u8| Some(vec![Address::repeat_byte(b)]);
        assert_eq!(h.penalties(last, 0), a(6));
        assert_eq!(h.penalties(last, 1), Some(vec![]), "epoch 7 had no switch");
        assert_eq!(h.penalties(last, 2), a(3));
        assert_eq!(h.penalties(last, 3), a(1));
        assert_eq!(h.penalties(last, 4), None, "below the kept switches");
    }

    /// canonical's binary search never reads the block just below the current switch,
    /// so a one-block previous epoch gives an empty list; so does a search start below block 0.
    #[test]
    fn one_block_previous_epoch_has_no_penalties() {
        let (mut h, last) = switch_chain(4, &[(1, 5), (3, 6), (4, 7)]);
        let a = |b: u8| Some(vec![Address::repeat_byte(b)]);
        assert_eq!(h.penalties(last, 0), a(4));
        assert_eq!(
            h.penalties(last, 1),
            Some(vec![]),
            "epoch 6 is block 3 only"
        );
        assert_eq!(h.penalties(last, 2), a(1));
        h.spec.xdpos.epoch = 3;
        assert_eq!(h.penalties(last, 2), Some(vec![]), "4 - 3 * 2 underflows");
    }

    /// at a subnet gap, a masternode that signed a block of the last 150 (a multiple of
    /// 15) is released from the penalties, as the official `HookPenalty` does.
    #[test]
    fn subnet_gap_releases_comeback_signers() {
        let (a, b) = (Address::repeat_byte(0xa), Address::repeat_byte(0xb));
        let gap_pens = |signer: Option<Address>| {
            let mut h = bare();
            h.spec.xdpos.subnet = true;
            h.spec.xdpos.v2.as_mut().unwrap().switch_block = 0;
            let (epoch, gap) = (h.spec.xdpos.epoch, h.spec.xdpos.gap);
            let genesis = h.tip().hash;
            h.put_subnet_snap(SubnetSnapshot::new(0, genesis, vec![a, b], vec![]));
            let mut hashes = BTreeMap::new();
            for n in 1..=epoch - gap {
                let header = Header {
                    number: n,
                    parent_hash: h.tip().hash,
                    coinbase: a,
                    ..Header::default()
                };
                let hash = header.hash();
                hashes.insert(n, hash);
                // b signs block 420 in block 430: inside `gap - 150 + 1..gap`.
                let signs = match signer {
                    Some(s) if n == 430 => vec![SignTx {
                        sender: s,
                        signed: hashes[&420],
                        ok: true,
                    }],
                    _ => vec![],
                };
                h.blocks.push_back(Stored {
                    hash,
                    header,
                    miner: a,
                    signs,
                    body: Body::default(),
                    receipts: vec![],
                });
            }
            let n = epoch - gap;
            h.record_subnet_gap(n, hashes[&n]).unwrap();
            h.subnet_snap(hashes[&n]).unwrap().next_penalties.clone()
        };
        assert_eq!(gap_pens(None), vec![b], "b mined nothing");
        assert_eq!(gap_pens(Some(b)), Vec::<Address>::new(), "b came back");
    }

    /// Blocks `1..=tip`, each with its own number as penalty, and V2 switches at `(number, epoch)`.
    /// The spec epoch is 1, so no canonical search start underflows.
    fn switch_chain(tip: u64, switches: &[(u64, u64)]) -> (HistInner, B256) {
        let mut h = bare();
        h.spec.xdpos.epoch = 1;
        let mut last = B256::ZERO;
        for n in 1..=tip {
            let header = Header {
                number: n,
                penalties: Address::repeat_byte(n as u8).to_vec().into(),
                ..Header::default()
            };
            last = header.hash();
            if let Some(&(_, epoch)) = switches.iter().find(|w| w.0 == n) {
                h.switches.push(Switch {
                    number: n,
                    hash: last,
                    round: 0,
                    epoch,
                });
            }
            h.blocks.push_back(Stored {
                hash: last,
                header,
                miner: Address::ZERO,
                signs: vec![],
                body: Body::default(),
                receipts: vec![],
            });
        }
        (h, last)
    }

    /// CertiK XDC-35: an empty or misaligned stored row is no gap pool, a whole row is one.
    #[test]
    fn audit_xdc35_an_empty_gap_row_is_not_a_pool() {
        assert!(gap_of_row(450, &[]).is_none());
        assert!(gap_of_row(450, &[1u8; 19]).is_none());
        assert!(gap_of_row(450, &[1u8; 21]).is_none());
        let g = gap_of_row(450, &[[1u8; 20], [2u8; 20]].concat()).unwrap();
        assert_eq!(g.number, 450);
        assert_eq!(
            g.candidates,
            vec![Address::repeat_byte(1), Address::repeat_byte(2)]
        );
    }

    /// The window holds every header, body and receipt a consensus rule reads below the block it runs
    /// on, on every network, at genesis, around the V2 switch and far above it.
    #[test]
    fn window_covers_every_rule() {
        for net in Network::ALL {
            let spec = net.spec();
            let w = window_of(&spec);
            let sw = spec.xdpos.v2.as_ref().map_or(0, |v| v.switch_block);
            let e = spec.xdpos.epoch;
            for pivot in [
                e,
                sw.saturating_sub(e),
                sw,
                sw + 5 * e,
                sw + 100_000,
                100_000_000,
            ] {
                let r = Retention::derive(&spec, pivot).unwrap();
                for c in [Class::Header, Class::Body, Class::Receipt] {
                    // the window counts the block being imported, the retention its pivot
                    assert!(
                        r.window(c).0 < w,
                        "{net:?} {pivot} {c:?} {:?} {w}",
                        r.window(c)
                    );
                }
            }
        }
    }

    #[test]
    fn rows_round_trip() {
        let w = Switch {
            number: 7,
            hash: B256::repeat_byte(3),
            round: 1 << 40,
            epoch: 9,
        };
        let back = switch_of_row(7, &switch_row(&w)).unwrap();
        assert_eq!(
            (back.hash, back.round, back.epoch),
            (w.hash, w.round, w.epoch)
        );
        let g = SnapshotV2 {
            number: 5,
            candidates: vec![Address::repeat_byte(1), Address::repeat_byte(2)],
        };
        assert_eq!(
            gap_of_row(5, &gap_row(&g)).unwrap().candidates,
            g.candidates
        );
        assert!(gap_of_row(5, &[0; 21]).is_none());
    }

    #[test]
    fn subnet_snapshots_are_stored_only_on_a_subnet_spec() {
        let mut h = bare();
        assert!(!h.spec.xdpos.subnet);
        let hash = B256::repeat_byte(7);
        let snap = SubnetSnapshot::new(0, hash, vec![Address::repeat_byte(1)], vec![]);
        h.put_subnet_snap(snap.clone());
        assert!(
            h.subnet_snap(hash).is_none(),
            "mainnet/Apothem must not store a subnet snapshot"
        );

        h.spec.xdpos.subnet = true;
        h.put_subnet_snap(snap.clone());
        assert_eq!(h.subnet_snap(hash), Some(&snap));
        // Packed ConsensusSnapshot encoding is unchanged.
        let g = SnapshotV2 {
            number: 5,
            candidates: vec![Address::repeat_byte(1), Address::repeat_byte(2)],
        };
        assert_eq!(
            gap_of_row(5, &gap_row(&g)).unwrap().candidates,
            g.candidates
        );
    }

    /// The first V2 reward of a chain that switches at its first checkpoint (epoch 30, switch 30) walks down
    /// to the genesis block; geth counts it as an epoch switch, and a reader that did not left the reward
    /// with no window (`no second epoch switch below block 60`, the gate D devnet).
    #[test]
    fn genesis_is_a_v1_epoch_switch() {
        assert!(v1_epoch_switch(0, 30, 30));
        assert!(v1_epoch_switch(30, 30, 30));
        assert!(!v1_epoch_switch(15, 30, 30));
        assert!(
            !v1_epoch_switch(60, 30, 30),
            "above the switch the V2 rule decides"
        );
        assert!(v1_epoch_switch(900, 2700, 900));
    }

    /// A V1 history from a genesis block, over no store.
    fn bare() -> HistInner {
        let spec = Network::Apothem.spec();
        let g = Header::default();
        HistInner {
            spec,
            base: 0,
            blocks: VecDeque::from([Stored {
                hash: g.hash(),
                header: g,
                miner: Address::ZERO,
                signs: vec![],
                body: Body::default(),
                receipts: vec![],
            }]),
            window: 1000,
            src: None,
            codes: BTreeMap::new(),
            wide: BTreeMap::new(),
            wide_undo: BTreeMap::new(),
            undo_from: None,
            snaps: BTreeMap::from([(0, Snapshot::new(0, B256::ZERO, []))]),
            gaps: BTreeMap::new(),
            switches: vec![],
            td: U256::ZERO,
            code_cache: CodeCache::default(),
            fork: None,
            subnet_snaps: SnapshotStore::default(),
        }
    }

    fn push_on(h: &mut HistInner, salt: u8, wide: Vec<(Address, Option<WideBalance>)>) {
        let header = Header {
            number: h.tip_number() + 1,
            parent_hash: h.tip().hash,
            difficulty: U256::from(1),
            extra_data: vec![salt].into(),
            ..Header::default()
        };
        let n = header.number;
        let s = Stored {
            hash: header.hash(),
            header,
            miner: Address::ZERO,
            signs: vec![],
            body: Body::default(),
            receipts: vec![],
        };
        let snap = Snapshot::new(n, s.hash, []);
        h.push(s, BTreeMap::new(), wide, Some(snap), None);
    }

    fn w(b: u8) -> WideBalance {
        WideBalance::from_be_bytes(&[b; 33])
    }

    /// a branch switch across blocks that changed balances above 2^256 restores them from the
    /// per-block undo, then the node takes the other branch; without the undo it is refused.
    #[test]
    fn a_reorg_across_wide_balances_restores_them() {
        let (a, b) = (Address::repeat_byte(0xa), Address::repeat_byte(0xb));
        let mut h = bare();
        push_on(&mut h, 0, vec![(a, Some(w(1)))]);
        push_on(&mut h, 0, vec![(a, Some(w(2))), (b, Some(w(3)))]);
        push_on(&mut h, 0, vec![(a, None), (b, Some(w(3)))]);
        assert_eq!(h.wide, BTreeMap::from([(b, w(3))]));

        // a one-block reorg
        let dropped = h.pop_to(2).unwrap();
        assert_eq!(dropped.len(), 1);
        assert_eq!(h.wide, BTreeMap::from([(a, w(2)), (b, w(3))]));
        push_on(&mut h, 1, vec![(a, Some(w(4)))]);
        assert_eq!(h.tip_number(), 3);
        assert_eq!(h.wide, BTreeMap::from([(a, w(4)), (b, w(3))]));
        push_on(&mut h, 1, vec![]);

        // deeper: back to before any wide account
        h.pop_to(1).unwrap();
        assert_eq!(h.wide, BTreeMap::from([(a, w(1))]));
        h.pop_to(0).unwrap();
        assert!(h.wide.is_empty());
        assert!(h.wide_undo.is_empty());

        // wide accounts held from a start, with no undo of the blocks below the first push
        let mut h = bare();
        push_on(&mut h, 0, vec![]);
        h.undo_from = None;
        h.wide.insert(a, w(9));
        push_on(&mut h, 0, vec![(a, Some(w(8)))]);
        assert_eq!(h.undo_from, Some(2));
        assert!(h.can_pop_to(1).is_ok(), "block 2 has its undo");
        let e = h.can_pop_to(0).unwrap_err();
        assert!(e.contains("no undo"), "{e}");
        h.pop_to(1).unwrap();
        assert_eq!(h.wide, BTreeMap::from([(a, w(9))]));
    }

    /// CertiK XDC-30: `begin == end` at a switch block gives that block, not an empty list; the ends of a
    /// longer range are both included, a range below the first switch is empty.
    #[test]
    fn audit_xdc30_begin_equal_to_end_at_a_switch_block_returns_it() {
        let mut h = bare();
        let sw = [900u64, 1800, 2700, 3600];
        h.switches = sw
            .iter()
            .map(|&number| Switch {
                number,
                hash: B256::ZERO,
                round: 0,
                epoch: 0,
            })
            .collect();
        let run = |b, e| h.switch_numbers_between(b, e);
        assert_eq!(run(1800, 1800), vec![1800]);
        assert_eq!(run(1801, 1801), Vec::<u64>::new());
        assert_eq!(run(900, 3600), sw.to_vec());
        assert_eq!(run(901, 3599), vec![1800, 2700]);
        assert_eq!(run(0, 899), Vec::<u64>::new());
        assert_eq!(run(2700, 1800), Vec::<u64>::new(), "begin above end");
    }
}
