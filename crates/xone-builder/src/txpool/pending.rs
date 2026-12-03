//! The executable lists, and the flows that move transactions between queue and pending: add, reset
//! (promote, demote), removal and truncation. geth `legacypool.go:944-1215`, `:1385-1440`, `:1543-2109`.

use super::{
    list::{Add, List, Tx},
    tier_price, validate, Error, Pool,
};
use alloy_primitives::{Address, B256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use xone_state::StateRead;

/// Reorgs deeper than this many blocks are not reinjected (geth `legacypool.go:1747`).
pub const MAX_REORG_DEPTH: u64 = 64;

/// The block delta of a head change, from the common ancestor (geth `reset`, `legacypool.go:1773-1810`).
pub struct Branch {
    /// Blocks between the old head and the new head, `|old - new|` as geth counts it.
    pub depth: u64,
    pub discarded: Vec<Arc<super::PoolTx>>,
    pub included: BTreeSet<B256>,
}

/// What [`Pool::reset_touched`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetKind {
    /// Only the touched senders were revalidated.
    Incremental,
    /// The change was not describable by a touched set: every sender was revalidated.
    Full,
}

/// What [`Pool::reset_reorg`] did with the discarded transactions.
#[derive(Debug, PartialEq, Eq)]
pub enum Reorged {
    /// One admission result per discarded transaction that the new branch does not include.
    Reinjected(Vec<Result<(), Error>>),
    /// The reorg is deeper than [`MAX_REORG_DEPTH`]: the pool followed the head and nothing was reinjected.
    TooDeep { depth: u64 },
}

impl Pool {
    /// `--rpc.txforward.local=false`: every admission check of [`Self::add_batch`] that
    /// does not depend on what the pool would evict (known, basic, denylist, nonce, balance, fee
    /// floor, delegation), without inserting the transaction.
    pub fn check_decoded<S: StateRead>(
        &mut self,
        state: &S,
        tx: &super::PoolTx,
    ) -> Result<(), Error> {
        if self.all.get(&tx.hash).is_some() {
            return Err(Error::AlreadyKnown);
        }
        validate::basics(self, tx)?;
        validate::with_state(self, state, tx)
    }

    /// geth `Add(txs, sync)` for remote transactions: basic checks, then each transaction under the
    /// pool lock, then one reorg run for the accounts that may have become promotable
    /// (`legacypool.go:1244-1340`). One result per transaction.
    pub fn add_batch<S: StateRead>(
        &mut self,
        state: &S,
        now: u64,
        txs: &[Arc<super::PoolTx>],
    ) -> Vec<Result<(), Error>> {
        self.now = now;
        let mut res: Vec<Result<(), Error>> = Vec::with_capacity(txs.len());
        let mut any = false;
        for t in txs {
            if self.all.get(&t.hash).is_some() {
                res.push(Err(Error::AlreadyKnown));
                continue;
            }
            match validate::basics(self, t) {
                Ok(()) => {
                    any = true;
                    res.push(Ok(()));
                }
                Err(e) => res.push(Err(e)),
            }
        }
        if !any {
            return res;
        }
        let mut dirty = BTreeSet::new();
        for (i, t) in txs.iter().enumerate() {
            if res[i].is_err() {
                continue;
            }
            match self.add_one(state, t) {
                Ok(replaced) => {
                    if !replaced {
                        dirty.insert(t.from());
                    }
                }
                Err(e) => res[i] = Err(e),
            }
        }
        let accounts: Vec<Address> = dirty.into_iter().collect();
        let promoted = self.promote_executables(state, &accounts);
        self.truncate_pending(state);
        self.truncate_queue();
        self.flush_events(promoted);
        self.changes_since_reorg = 0;
        res
    }

    /// Decode and add: each `raw` is a consensus encoding. A decode failure is that transaction's result.
    pub fn add_raw<S: StateRead>(
        &mut self,
        state: &S,
        now: u64,
        raws: &[&[u8]],
    ) -> Vec<Result<(), Error>> {
        let chain = self.spec.chain_id;
        let decoded: Vec<_> = raws
            .iter()
            .map(|r| super::PoolTx::decode(r, chain))
            .collect();
        self.add_decoded(state, now, decoded)
    }

    /// [`Self::add_raw`] for transactions already decoded and sender-recovered with
    /// [`super::PoolTx::decode`]: the caller does the signature recovery before it takes
    /// whatever lock guards the pool, so a large gossip batch does not hold it for the recoveries.
    /// One result per input, in order; a decode error is returned as it is.
    pub fn add_decoded<S: StateRead>(
        &mut self,
        state: &S,
        now: u64,
        decoded: Vec<Result<Arc<super::PoolTx>, Error>>,
    ) -> Vec<Result<(), Error>> {
        let mut out: Vec<Result<(), Error>> = Vec::with_capacity(decoded.len());
        let mut txs = Vec::new();
        let mut at = Vec::new();
        for (i, d) in decoded.into_iter().enumerate() {
            match d {
                Ok(t) => {
                    out.push(Ok(()));
                    txs.push(t);
                    at.push(i);
                }
                Err(e) => out.push(Err(e)),
            }
        }
        for (k, r) in self.add_batch(state, now, &txs).into_iter().enumerate() {
            out[at[k]] = r;
        }
        out
    }

    /// `add`, `legacypool.go:944-1130`. `Ok(true)` means the transaction replaced one or went straight to
    /// pending, so the account is not marked for promotion.
    fn add_one<S: StateRead>(&mut self, state: &S, tx: &Tx) -> Result<bool, Error> {
        if self.all.get(&tx.hash).is_some() {
            return Err(Error::AlreadyKnown);
        }
        validate::with_state(self, state, tx)?;
        let from = tx.from();
        if let Some(r) = self.try_special_fast_path(state, from, tx) {
            return r;
        }
        let global = self.cfg.global_slots.saturating_add(self.cfg.global_queue);
        let slots = self.all.slots() + tx.slots();
        if u64::try_from(slots).unwrap_or(u64::MAX) > global {
            if !self.protected.contains(&from) && self.priced.underpriced(&self.all, tx) {
                return Err(Error::Underpriced);
            }
            if self.changes_since_reorg
                > usize::try_from(self.cfg.global_slots / 4).unwrap_or(usize::MAX)
            {
                return Err(Error::PoolOverflow);
            }
            let need = slots - usize::try_from(global).unwrap_or(usize::MAX);
            let Some(drop) = self.priced.discard(&self.all, need, &self.protected) else {
                return Err(Error::PoolOverflow);
            };
            if self.is_gapped(state, from, tx) {
                let replaces_pending = drop.iter().any(|d| {
                    self.pending
                        .get(&d.from())
                        .is_some_and(|l| l.contains(d.tx.nonce))
                });
                if replaces_pending {
                    for d in &drop {
                        self.priced.put(d);
                    }
                    return Err(Error::FutureReplacePending);
                }
            }
            for d in &drop {
                let dropped = self.remove_tx(state, d.hash, false);
                self.changes_since_reorg += dropped;
            }
        }
        if tx
            .tx
            .frame
            .as_deref()
            .is_some_and(|f| !f.nonce_keys.is_empty())
        {
            return self.add_keyed(tx);
        }
        // Replace an executable transaction.
        if let Some(list) = self
            .pending
            .get_mut(&from)
            .filter(|l| l.contains(tx.tx.nonce))
        {
            let Add::Inserted(old) = list.add(tx, self.cfg.price_bump) else {
                return Err(Error::ReplaceUnderpriced);
            };
            if let Some(o) = &old {
                self.all.remove(&o.hash);
                self.priced.removed(1, &self.all);
                self.replaced.note(o.hash, tx.hash);
                self.emit(super::lifecycle::Event::Replaced {
                    old: o.hash,
                    new: tx.hash,
                });
            }
            self.all.add(tx);
            self.priced.put(tx);
            self.queue_tx_event(tx);
            self.queue.bump(from, self.now);
            return Ok(old.is_some());
        }
        self.enqueue_tx(state, tx, true)
    }

    /// EIP-8141: a frame transaction with keyed nonces goes straight to `keyed`; admission
    /// checked its nonce slots and that the sender holds no other frame transaction, so an
    /// entry already there is a same-nonce replacement and needs the price bump.
    fn add_keyed(&mut self, tx: &Tx) -> Result<bool, Error> {
        let from = tx.from();
        let old = self.keyed.get(&from).cloned();
        if let Some(o) = &old {
            let pct = alloy_primitives::U256::from(100u64.saturating_add(self.cfg.price_bump));
            let thr = |v: u128| {
                alloy_primitives::U256::from(v).saturating_mul(pct)
                    / alloy_primitives::U256::from(100u64)
            };
            if o.fee_cap() >= tx.fee_cap()
                || o.tip_cap() >= tx.tip_cap()
                || alloy_primitives::U256::from(tx.fee_cap()) < thr(o.fee_cap())
                || alloy_primitives::U256::from(tx.tip_cap()) < thr(o.tip_cap())
            {
                return Err(Error::ReplaceUnderpriced);
            }
            self.all.remove(&o.hash);
            self.priced.removed(1, &self.all);
            self.replaced.note(o.hash, tx.hash);
            self.emit(super::lifecycle::Event::Replaced {
                old: o.hash,
                new: tx.hash,
            });
        }
        self.keyed.insert(from, tx.clone());
        self.all.add(tx);
        self.priced.put(tx);
        self.queue_tx_event(tx);
        self.emit(super::lifecycle::Event::Pending(tx.hash));
        Ok(old.is_some())
    }

    /// `isGapped`, `legacypool.go:1132-1156`: whether the transaction cannot execute even after the
    /// queued ones of its account are promoted.
    fn is_gapped<S: StateRead>(&mut self, state: &S, from: Address, tx: &Tx) -> bool {
        // a keyed frame transaction does not use the account nonce
        if tx
            .tx
            .frame
            .as_deref()
            .is_some_and(|f| !f.nonce_keys.is_empty())
        {
            return false;
        }
        let next = self.nonces.get(state, from);
        if tx.tx.nonce <= next {
            return false;
        }
        let Some(q) = self.queue.get(&from) else {
            return true;
        };
        (next..tx.tx.nonce).any(|n| !q.contains(n))
    }

    /// `promoteTx`, `legacypool.go:1182-1215`.
    pub(crate) fn promote_tx(&mut self, addr: Address, tx: &Tx) -> bool {
        let list = self.pending.entry(addr).or_insert_with(|| List::new(true));
        let Add::Inserted(old) = list.add(tx, self.cfg.price_bump) else {
            self.all.remove(&tx.hash);
            self.priced.removed(1, &self.all);
            return false;
        };
        if let Some(o) = &old {
            self.all.remove(&o.hash);
            self.priced.removed(1, &self.all);
            self.replaced.note(o.hash, tx.hash);
            self.emit(super::lifecycle::Event::Replaced {
                old: o.hash,
                new: tx.hash,
            });
        }
        self.nonces.set(addr, tx.tx.nonce.saturating_add(1));
        self.queue.bump(addr, self.now);
        true
    }

    /// `removeTx`, `legacypool.go:1386-1440`: drop a transaction; what a strict pending list loses by it goes
    /// back to the queue. Returns how many pending transactions were removed or demoted.
    pub(crate) fn remove_tx<S: StateRead>(
        &mut self,
        state: &S,
        hash: B256,
        out_of_band: bool,
    ) -> usize {
        let Some(tx) = self.all.get(&hash).cloned() else {
            return 0;
        };
        let addr = tx.from();
        self.all.remove(&hash);
        if out_of_band {
            self.priced.removed(1, &self.all);
        }
        if self.keyed.get(&addr).is_some_and(|t| t.hash == hash) {
            self.keyed.remove(&addr);
            return 1;
        }
        if let Some(p) = self.pending.get_mut(&addr) {
            let (removed, invalids) = p.remove(&tx);
            if removed {
                if p.is_empty() {
                    self.pending.remove(&addr);
                }
                for t in &invalids {
                    // The error is geth's to ignore too: the transaction stays in the lookup.
                    let _ = self.enqueue_tx(state, t, false);
                }
                self.nonces.set_if_lower(state, addr, tx.tx.nonce);
                return 1 + invalids.len();
            }
        }
        self.queue.remove(addr, &tx);
        0
    }

    /// `reset` plus `runReorg` for a new head, `legacypool.go:1543-1733`, `:1736-1830` (reinjection: [`Pool::reset_reorg`]). `state` is the state of the new head.
    pub fn reset<S: StateRead>(
        &mut self,
        state: &S,
        now: u64,
        number: u64,
        gas_limit: u64,
    ) -> Result<(), Error> {
        self.now = now;
        let old = (self.head.number, self.head.time);
        self.head = super::Head::new(&self.spec, number, self.head_time, gas_limit)?;
        self.trc21 = super::Trc21Fees::read(&self.spec, state, number);
        self.nonces = Default::default();
        self.forward_events(state);
        self.sweep_gas_cap(state, old);
        self.sweep_underpriced(state, old.0);
        let all = self.queue.addresses();
        let promoted = self.promote_executables(state, &all);
        self.demote_unexecutables(state);
        self.revalidate_frames(state);
        if let Some(base) = self.pending_base_fee(number) {
            self.priced.set_base_fee(base, &self.all);
        } else {
            self.priced.reheap(&self.all);
        }
        let next: BTreeMap<Address, u64> = self
            .pending
            .iter()
            .filter_map(|(a, l)| l.last().map(|t| (*a, t.tx.nonce.saturating_add(1))))
            .collect();
        self.nonces.set_all(next);
        self.truncate_pending(state);
        self.truncate_queue();
        self.flush_events(promoted);
        self.changes_since_reorg = 0;
        Ok(())
    }

    /// `runReorg` (`legacypool.go:1342-1349`, `dropWhere` "gas-limit-cap"): when the head moves from
    /// `old` (number, time) across a fork that lowers the per-transaction gas cap (Osaka, EIP-7825),
    /// every held transaction above the new cap is dropped, pending and queued. Promotion does not
    /// check the cap, so this runs before it; such a transaction left pending would never be built
    /// and would hold its sender's pending nonce for ever.
    fn sweep_gas_cap<S: StateRead>(&mut self, state: &S, (number, time): (u64, u64)) {
        let Some(cap) = validate::gas_cap(&self.spec, self.head.number, self.head.time)
            .filter(|&c| validate::gas_cap(&self.spec, number, time).is_none_or(|o| c < o))
        else {
            return;
        };
        let drop: Vec<B256> = self
            .all
            .values()
            .filter(|t| t.tx.gas > cap)
            .map(|t| t.hash)
            .collect();
        for h in &drop {
            self.remove_tx(state, *h, false);
            self.emit(super::lifecycle::Event::Evicted(*h));
        }
        self.priced.removed(drop.len(), &self.all);
    }

    /// XDPoSChain `runReorg` (`raisedGasPriceFloor`, `sweepUnderpriced`, `legacypool.go:1351-1359`,
    /// `:1723-1757`, XinFinOrg/XDPoSChain#2532): when the head moves from `old` across a gas tier that
    /// raises the floor of the pending block, every held transaction priced below the new floor is dropped,
    /// pending and queued. Such a transaction can no longer be built and would hold its sender's pending
    /// nonce for ever; promotion does not check price, so this runs before it. Unpriced special
    /// transactions are exempt, as at admission.
    fn sweep_underpriced<S: StateRead>(&mut self, state: &S, old: u64) {
        if self.spec.ethereum_rules {
            return;
        }
        let floor = validate::min_gas_price(&self.spec, self.head.number);
        if floor <= validate::min_gas_price(&self.spec, old) {
            return;
        }
        let drop: Vec<B256> = self
            .all
            .values()
            .filter(|t| !t.is_unpriced() && t.fee_cap() < floor)
            .map(|t| t.hash)
            .collect();
        for h in &drop {
            self.remove_tx(state, *h, false);
            self.emit(super::lifecycle::Event::Evicted(*h));
        }
        self.priced.removed(drop.len(), &self.all);
    }

    /// [`Pool::reset`] for a head above the old head on the same branch, given the accounts every block since the
    /// last reset changed. Only those senders are read and revalidated; every other sender keeps its cached nonce and its
    /// lists, which an unchanged account cannot alter. Anything the touched set cannot describe is a full reset:
    /// a head that is not above the old one, another gas limit, fork rules, fee tier or TRC21 fee table, or a change of
    /// candidates ([`Pool::set_authority`]). Pool contents equal a full reset in every case (`tests/reset_touched.rs`).
    pub fn reset_touched<S: StateRead>(
        &mut self,
        state: &S,
        now: u64,
        number: u64,
        gas_limit: u64,
        touched: &BTreeSet<Address>,
    ) -> Result<ResetKind, Error> {
        let head = super::Head::new(&self.spec, number, self.head_time, gas_limit)?;
        let trc21 = super::Trc21Fees::read(&self.spec, state, number);
        let forks = |h: &super::Head| super::time_forks(&self.spec, h);
        let tier = |n: u64| {
            self.spec
                .london
                .is_active(n.saturating_add(1))
                .then(|| tier_price(&self.spec, n.saturating_add(1)))
        };
        // Ethereum: the base fee moves every block; the heap holds the old pending block's one
        let fee_same = if self.spec.ethereum_rules {
            self.pending_base_fee(number) == self.priced.base_fee()
        } else {
            tier(number) == tier(self.head.number)
        };
        let same = !self.full_next
            && number > self.head.number
            && gas_limit == self.head.gas_limit
            && head.rules == self.head.rules
            && forks(&head) == forks(&self.head)
            && trc21.caps == self.trc21.caps
            && trc21.price == self.trc21.price
            && fee_same
            && validate::min_gas_price(&self.spec, number)
                == validate::min_gas_price(&self.spec, self.head.number);
        if !same {
            self.full_next = false;
            self.reset(state, now, number, gas_limit)?;
            return Ok(ResetKind::Full);
        }
        self.now = now;
        self.head = head;
        self.trc21 = trc21;
        let accounts: Vec<Address> = touched.iter().copied().collect();
        for a in &accounts {
            self.nonces.forget(*a);
        }
        self.forward_events(state);
        let promoted = self.promote_executables(state, &accounts);
        self.demote_accounts(state, accounts.clone());
        self.revalidate_frames(state);
        for a in &accounts {
            if let Some(t) = self.pending.get(a).and_then(List::last) {
                self.nonces.set(*a, t.tx.nonce.saturating_add(1));
            }
        }
        self.truncate_pending(state);
        self.truncate_queue();
        self.flush_events(promoted);
        self.changes_since_reorg = 0;
        Ok(ResetKind::Incremental)
    }

    /// [`Pool::reset`] for a head that is not a child of the old head. `branch.discarded` are the transactions of
    /// the blocks the old branch lost, `branch.included` the hashes of those of the new branch (geth `reset`,
    /// `legacypool.go:1736-1816`: `TxDifference(discarded, included)`); those not included come back through
    /// normal admission on the new head state (`:1868-1871`, `addTxsLocked`), so nonce, balance, fee and
    /// bounds are checked again and a repeated call refuses them as already known. Deeper than
    /// [`MAX_REORG_DEPTH`] blocks (`:1747`, `depth > 64`) the pool is reset without reinjection.
    pub fn reset_reorg<S: StateRead>(
        &mut self,
        state: &S,
        now: u64,
        number: u64,
        gas_limit: u64,
        branch: &Branch,
    ) -> Result<Reorged, Error> {
        self.reset(state, now, number, gas_limit)?;
        if branch.depth > MAX_REORG_DEPTH {
            return Ok(Reorged::TooDeep {
                depth: branch.depth,
            });
        }
        for h in &branch.included {
            self.emit(super::lifecycle::Event::Mined(*h));
        }
        let lost: Vec<_> = branch
            .discarded
            .iter()
            .filter(|t| !branch.included.contains(&t.hash))
            .cloned()
            .collect();
        let out = self.add_batch(state, now, &lost);
        for t in &lost {
            self.emit(super::lifecycle::Event::Reinjected(t.hash));
        }
        Ok(Reorged::Reinjected(out))
    }

    /// `demoteUnexecutables`, `legacypool.go:2043-2109` (the full walk).
    fn demote_unexecutables<S: StateRead>(&mut self, state: &S) {
        let addrs: Vec<Address> = self.pending.keys().copied().collect();
        self.demote_accounts(state, addrs);
    }

    /// [`Self::demote_unexecutables`] for the pending lists of `addrs` only.
    fn demote_accounts<S: StateRead>(&mut self, state: &S, addrs: Vec<Address>) {
        let gas_limit = self.head.gas_limit;
        for a in addrs {
            if !self.pending.contains_key(&a) {
                continue;
            }
            let acct = state.account(a);
            let (nonce, bal) = acct.as_ref().map_or((0, Default::default()), |x| {
                (
                    x.nonce,
                    x.balance.to_u256().unwrap_or(alloy_primitives::U256::MAX),
                )
            });
            let Some(list) = self.pending.get_mut(&a) else {
                continue;
            };
            let olds = list.forward(nonce);
            let (drops, invalids) = list.filter(bal, gas_limit, &self.trc21);
            let gapped = if !list.is_empty() && !list.contains(nonce) {
                list.cap(0)
            } else {
                Vec::new()
            };
            let empty = list.is_empty();
            for t in olds.iter().chain(drops.iter()) {
                self.all.remove(&t.hash);
            }
            let mut gone = olds.len() + drops.len();
            for t in invalids.iter().chain(gapped.iter()) {
                // A refused re-queue (a special transaction already holds the nonce) leaves the
                // transaction in no list: drop it from the lookup too (GETH-AUDIT-2100).
                if self.enqueue_tx(state, t, false).is_err() {
                    self.all.remove(&t.hash);
                    gone += 1;
                }
            }
            self.priced.removed(gone, &self.all);
            if empty {
                self.pending.remove(&a);
            }
        }
    }

    /// `truncatePending`, `legacypool.go:1921-1999`: above `global_slots`, the accounts with more than
    /// `account_slots` transactions lose their highest nonces, the largest first, until they are level.
    /// Ties between accounts of equal length go by address (geth: by chance).
    pub(crate) fn truncate_pending<S: StateRead>(&mut self, state: &S) {
        let global = usize::try_from(self.cfg.global_slots).unwrap_or(usize::MAX);
        let acct_slots = usize::try_from(self.cfg.account_slots).unwrap_or(usize::MAX);
        let mut pending = 0usize;
        let mut spammers: Vec<(usize, Address)> = Vec::new();
        for (a, l) in &self.pending {
            pending += l.len();
            if l.len() > acct_slots && !self.locals.contains(a) {
                spammers.push((l.len(), *a));
            }
        }
        if pending <= global {
            return;
        }
        spammers.sort_by(|x, y| y.0.cmp(&x.0).then(x.1.cmp(&y.1)));
        let mut spammers = spammers.into_iter();
        let mut offenders: Vec<Address> = Vec::new();
        while pending > global {
            let Some((_, offender)) = spammers.next() else {
                break;
            };
            offenders.push(offender);
            if offenders.len() > 1 {
                let threshold = self.pending.get(&offender).map_or(0, List::len);
                while pending > global
                    && self
                        .pending
                        .get(&offenders[offenders.len() - 2])
                        .map_or(0, List::len)
                        > threshold
                {
                    for a in offenders[..offenders.len() - 1].iter().copied() {
                        self.cap_one(state, a);
                        pending = pending.saturating_sub(1);
                    }
                }
            }
        }
        if pending > global && !offenders.is_empty() {
            while pending > global
                && self
                    .pending
                    .get(&offenders[offenders.len() - 1])
                    .map_or(0, List::len)
                    > acct_slots
            {
                for a in offenders.clone() {
                    self.cap_one(state, a);
                    pending = pending.saturating_sub(1);
                }
            }
        }
    }

    /// `list.Cap(len - 1)` on one account, with the lookup and nonce bookkeeping.
    fn cap_one<S: StateRead>(&mut self, state: &S, a: Address) {
        let Some(l) = self.pending.get_mut(&a) else {
            return;
        };
        let caps = l.cap(l.len().saturating_sub(1));
        for t in &caps {
            self.all.remove(&t.hash);
            self.nonces.set_if_lower(state, a, t.tx.nonce);
        }
        self.priced.removed(caps.len(), &self.all);
    }

    /// geth `Pending`, `legacypool.go:524-583`: the executable transactions by sender, for the block
    /// packer. With `min_tip`, a list is cut at the first transaction whose effective tip at `base_fee`
    /// is below it, except special transactions, which are never cut for price; with `gas_cap`, at the
    /// first transaction above it.
    pub fn pending(
        &self,
        min_tip: Option<u128>,
        base_fee: u128,
        gas_cap: Option<u64>,
    ) -> BTreeMap<Address, Vec<Arc<super::PoolTx>>> {
        let mut out = BTreeMap::new();
        for (a, l) in &self.pending {
            let mut txs = l.flatten();
            for (i, t) in txs.iter().enumerate() {
                let low = min_tip.is_some_and(|m| {
                    !t.is_unpriced()
                        && t.fee_cap()
                            .checked_sub(base_fee)
                            .is_none_or(|room| room.min(t.tip_cap()) < m)
                });
                if low || gas_cap.is_some_and(|c| t.tx.gas > c) {
                    txs.truncate(i);
                    break;
                }
            }
            if !txs.is_empty() {
                out.insert(*a, txs);
            }
        }
        for (a, t) in &self.keyed {
            let low = min_tip.is_some_and(|m| {
                t.fee_cap()
                    .checked_sub(base_fee)
                    .is_none_or(|room| room.min(t.tip_cap()) < m)
            });
            if !low && gas_cap.is_none_or(|c| t.tx.gas <= c) {
                out.entry(*a).or_insert_with(Vec::new).push(t.clone());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::txpool::{special::Authority, Config, PoolTx};
    use alloy_primitives::{Bytes, U256};
    use xone_chainspec::Network;
    use xone_state::Account;

    struct St(Account);
    impl StateRead for St {
        fn account(&self, _: Address) -> Option<Account> {
            Some(self.0.clone())
        }
        fn storage(&self, _: Address, _: B256) -> U256 {
            U256::ZERO
        }
    }

    fn tx(from: Address, nonce: u64, to: Address, value: u64) -> Tx {
        Arc::new(PoolTx {
            hash: B256::with_last_byte(u8::try_from(nonce).unwrap() + to.0[19]),
            size: 120,
            tx: xone_executor::tx::Tx {
                ty: 0,
                chain_id: Some(51),
                nonce,
                gas_price: U256::from(625_000_000_000u64),
                priority_fee: None,
                gas: 200_000,
                to: Some(to),
                value: U256::from(value),
                data: Bytes::new(),
                access_list: vec![],
                from,
                blob_fee_cap: None,
                blob_hashes: vec![],
                authorizations: vec![],
                frame: None,
            },
        })
    }

    fn acct(balance: U256) -> St {
        St(Account {
            balance: balance.into(),
            ..Account::default()
        })
    }

    /// GETH-AUDIT-2100: a demoted transaction the queue refuses (a special one holds its nonce)
    /// must leave the lookup, else it keeps a slot and answers "already known" while in no list.
    #[test]
    fn demote_refused_by_queue_leaves_no_orphan() {
        let head = 85_000_000;
        let mut pool = Pool::new(
            Network::Apothem.spec(),
            &Config::default(),
            Authority::Syncing,
            head,
            50_000_000,
        )
        .unwrap();
        let a = Address::repeat_byte(1);
        let rich = acct(U256::from(10u64).pow(U256::from(24)));
        pool.reset(&rich, 1_700_000_000, head, 50_000_000).unwrap();
        let to = Address::repeat_byte(0x99);
        let (r0, r1) = (tx(a, 0, to, 10u64.pow(19)), tx(a, 1, to, 0));
        for t in [&r0, &r1] {
            assert!(pool.add_batch(&rich, 1_700_000_000, std::slice::from_ref(t))[0].is_ok());
        }
        // A special transaction queued at nonce 1, beside the pending one.
        let s1 = tx(a, 1, Address::with_last_byte(0x89), 0);
        pool.queue.add(&s1, 10, 1_700_000_000).unwrap();
        pool.all.add(&s1);
        // r0 no longer affordable: r0 dropped, r1 demoted into a queue that refuses it.
        let poor = acct(U256::from(10u64).pow(U256::from(18)));
        pool.reset(&poor, 1_700_000_012, head + 1, 50_000_000)
            .unwrap();
        let (p, q) = pool.stats();
        assert_eq!(pool.len().0, p + q, "lookup holds a transaction in no list");
    }
}
