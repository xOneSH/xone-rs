//! Block construction from the pool's pending set (`spec/producer/construction.md`).
//!
//! [`select`] is geth `fillTransactions` and `commitTransactions` (`miner/worker.go:557-723`, `:725-806`)
//! with the XDC rules: the leading special transactions of every account go first and outside the price
//! check (`miner/worker.go:762-773`, `splitSpecialTxs` `:808-834`); the rest goes by price and nonce
//! (`core/txpool/txorder/ordering.go`); a transaction that does not fit the gas left skips its account; a
//! sign transaction with short calldata or for a block not below the one being built is skipped, and at
//! most `2 * maxMasternodesV2` go in one block (`:661-690`). An executed transaction is reported by the
//! caller's `commit`, which is geth's `commitTransaction`.
//!
//! [`assemble`] is `Finalize` and `FinalizeAndAssemble`: the roots that execution produced go into the
//! header (`xdpos.go:1713-1717`, `engine_v2/engine.go:798-801`).

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque},
    sync::Arc,
};

use alloy_primitives::{Address, Bloom, B256};
use xone_primitives::Header;

use crate::txpool::{special::SIGN_CALLDATA_LEN, PoolTx};

/// geth `params.TxGas`: the least a transaction may declare.
const TX_GAS: u64 = 21_000;
/// `Keccak256(RLP([]))`, geth `types.EmptyUncleHash` (`core/types/hashes.go:29`).
pub const EMPTY_UNCLE_HASH: B256 =
    alloy_primitives::b256!("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");

/// What the caller's execution says about one transaction (geth `commitTransaction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Commit {
    /// Applied; this much gas was used.
    Used(u64),
    /// `ErrNonceTooLow`: the pool is behind the head. The next one of the sender is tried.
    NonceTooLow,
    /// Anything else: the sender's later transactions are dropped (nonce too high).
    Invalid,
}

/// A pending transaction and when the pool first saw it (geth `LazyTransaction.Time`, the tie break).
#[derive(Debug, Clone)]
pub struct Cand {
    pub tx: Arc<PoolTx>,
    pub seen: u64,
}

pub struct Params {
    /// Number of the block being built.
    pub number: u64,
    pub gas_limit: u64,
    /// `--miner.blockvotegascap`: stop once this much gas is used. Zero or the gas limit: no cap.
    pub soft_gas_cap: u64,
    pub base_fee: Option<u128>,
    /// `2 * maxMasternodesV2` (`miner/worker.go:123-128`).
    pub max_sign_txs: usize,
    /// `--dev.order fifo`: account heads in arrival order (`Cand::seen`, then address)
    /// instead of by tip. Nonce order within an account and every admission check are unchanged.
    /// `false` on every public network.
    pub fifo: bool,
    /// `--txpool.priority-senders`: their transactions go after the special ones and before
    /// all others; the base fee check and nonce order stay. Empty: geth order.
    pub priority: BTreeSet<Address>,
}

/// The order of account heads: higher effective tip first, then earlier seen, then lower address
/// (geth `txorder` price-and-time heap). Addresses are unique among heads, so the order is total
/// and the pick is the one a scan with the same comparison makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    tip: u128,
    seen: u64,
    addr: Address,
}

impl Ord for Key {
    /// `Greater` is better: `BinaryHeap` pops the greatest.
    fn cmp(&self, o: &Self) -> Ordering {
        self.tip
            .cmp(&o.tip)
            .then(o.seen.cmp(&self.seen))
            .then(o.addr.cmp(&self.addr))
    }
}

impl PartialOrd for Key {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

struct Head {
    key: Key,
    cand: Cand,
}

impl PartialEq for Head {
    fn eq(&self, o: &Self) -> bool {
        self.key == o.key
    }
}
impl Eq for Head {}
impl Ord for Head {
    fn cmp(&self, o: &Self) -> Ordering {
        self.key.cmp(&o.key)
    }
}
impl PartialOrd for Head {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

/// Heads of the accounts' queues in a binary heap: the best is read in O(1), and `pop` and
/// `shift` cost O(log n) instead of a scan of every sender.
struct Heap {
    rest: BTreeMap<Address, VecDeque<Cand>>,
    heads: BinaryHeap<Head>,
    fifo: bool,
}

fn tip(c: &Cand, base_fee: Option<u128>) -> Option<u128> {
    let Some(b) = base_fee else {
        return Some(c.tx.min_tip_value(None));
    };
    match c.tx.effective_tip(b) {
        // a special transaction at price 0 yields no tip (`ordering.go:42-52`); any other is refused
        None => c.tx.is_special().then_some(0),
        Some(tip) => Some(tip),
    }
}

fn head(addr: Address, cand: Cand, tip: u128) -> Head {
    Head {
        key: Key {
            tip,
            seen: cand.seen,
            addr,
        },
        cand,
    }
}

impl Heap {
    fn new(pending: BTreeMap<Address, Vec<Cand>>, base_fee: Option<u128>, fifo: bool) -> Self {
        let mut rest = BTreeMap::new();
        let mut heads = Vec::new();
        for (a, txs) in pending {
            let mut q: VecDeque<Cand> = txs.into();
            if let Some(first) = q.pop_front() {
                if let Some(t) = tip(&first, base_fee) {
                    heads.push(head(a, first, if fifo { 0 } else { t }));
                    rest.insert(a, q);
                }
            }
        }
        Self {
            rest,
            heads: BinaryHeap::from(heads),
            fifo,
        }
    }

    /// The best head.
    fn best(&self) -> Option<&Cand> {
        self.heads.peek().map(|h| &h.cand)
    }

    /// `Pop`: the best account leaves.
    fn pop(&mut self) {
        if let Some(h) = self.heads.pop() {
            self.rest.remove(&h.key.addr);
        }
    }

    /// `Shift`: the best account's next transaction takes its place, when it is admissible.
    fn shift(&mut self, base_fee: Option<u128>) {
        let Some(h) = self.heads.pop() else {
            return;
        };
        let a = h.key.addr;
        if let Some(next) = self.rest.get_mut(&a).and_then(VecDeque::pop_front) {
            if let Some(t) = tip(&next, base_fee) {
                let t = if self.fifo { 0 } else { t };
                self.heads.push(head(a, next, t));
                return;
            }
        }
        self.rest.remove(&a);
    }
}

/// The special transactions at the front of each account's queue, and the rest (`splitSpecialTxs`): only the
/// uninterrupted special run at the front moves; a special transaction behind a paid nonce stays.
fn split_special(
    pending: BTreeMap<Address, Vec<Cand>>,
) -> (BTreeMap<Address, Vec<Cand>>, BTreeMap<Address, Vec<Cand>>) {
    let (mut special, mut normal) = (BTreeMap::new(), BTreeMap::new());
    for (a, txs) in pending {
        let (s, n): (Vec<Cand>, Vec<Cand>) = {
            let k = txs.iter().take_while(|c| c.tx.is_special()).count();
            let mut v = txs;
            let n = v.split_off(k);
            (v, n)
        };
        if !s.is_empty() {
            special.insert(a, s);
        }
        if !n.is_empty() {
            normal.insert(a, n);
        }
    }
    (special, normal)
}

struct Fill<'a, F> {
    p: &'a Params,
    commit: F,
    out: Vec<Arc<PoolTx>>,
    gas_left: u64,
    used: u64,
    signs: usize,
    skipped: Skipped,
}

/// the pool transactions a selection passed over, by reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Skipped {
    /// Their gas limit no longer fit in the block.
    pub gas: u64,
    /// Block-signer transactions over the cap, too short, or for a block not yet past.
    pub sign: u64,
    /// The commit said the nonce is too low.
    pub nonce: u64,
    /// The commit refused them (or the producer stopped).
    pub invalid: u64,
}

impl Skipped {
    pub fn total(&self) -> u64 {
        self.gas + self.sign + self.nonce + self.invalid
    }
}

impl<F: FnMut(&PoolTx) -> Commit> Fill<'_, F> {
    /// geth `commitTransactions`.
    fn run(&mut self, pending: BTreeMap<Address, Vec<Cand>>, fee: Option<u128>) {
        let mut heap = Heap::new(pending, fee, self.p.fifo);
        loop {
            if self.gas_left < TX_GAS {
                return;
            }
            if self.p.soft_gas_cap > 0 && self.used >= self.p.soft_gas_cap {
                return;
            }
            let Some(best) = heap.best() else { return };
            let t = best.tx.clone();
            if self.gas_left < t.tx.gas {
                self.skipped.gas += 1;
                heap.pop();
                continue;
            }
            if t.tx.to == Some(xone_evm::route::BLOCK_SIGNERS) {
                let d = t.tx.data.as_ref();
                let signed = d
                    .get(4..36)
                    .map(|w| w[24..].iter().fold(0u64, |a, b| (a << 8) | u64::from(*b)));
                if d.len() < SIGN_CALLDATA_LEN
                    || signed.is_none_or(|n| n >= self.p.number)
                    || self.signs >= self.p.max_sign_txs
                {
                    self.skipped.sign += 1;
                    heap.pop();
                    continue;
                }
            }
            match (self.commit)(&t) {
                Commit::Used(g) => {
                    self.out.push(t.clone());
                    // geth refunds what a transaction did not use to the pool
                    self.gas_left = self.gas_left.saturating_sub(g);
                    self.used += g;
                    self.signs += usize::from(t.tx.to == Some(xone_evm::route::BLOCK_SIGNERS));
                    heap.shift(fee);
                }
                Commit::NonceTooLow => {
                    self.skipped.nonce += 1;
                    heap.shift(fee);
                }
                Commit::Invalid => {
                    self.skipped.invalid += 1;
                    heap.pop();
                }
            }
        }
    }
}

/// The transactions of a block in order. `commit` executes one on the block's state and says what happened;
/// geth runs the special ones with no base fee check, then the locals and the rest by price.
/// The priority senders ([`Params::priority`]) run between the special ones and the rest.
pub fn select<F: FnMut(&PoolTx) -> Commit>(
    pending: BTreeMap<Address, Vec<Cand>>,
    p: &Params,
    commit: F,
) -> Vec<Arc<PoolTx>> {
    select_counted(pending, p, commit).0
}

/// [`select`], and what it passed over and why.
pub fn select_counted<F: FnMut(&PoolTx) -> Commit>(
    pending: BTreeMap<Address, Vec<Cand>>,
    p: &Params,
    commit: F,
) -> (Vec<Arc<PoolTx>>, Skipped) {
    let (special, normal) = split_special(pending);
    let mut f = Fill {
        p,
        commit,
        out: Vec::new(),
        gas_left: p.gas_limit,
        used: 0,
        signs: 0,
        skipped: Skipped::default(),
    };
    f.run(special, None);
    if p.priority.is_empty() {
        f.run(normal, p.base_fee);
    } else {
        let (first, rest): (BTreeMap<_, _>, BTreeMap<_, _>) = normal
            .into_iter()
            .partition(|(a, _)| p.priority.contains(a));
        f.run(first, p.base_fee);
        f.run(rest, p.base_fee);
    }
    (f.out, f.skipped)
}

/// What execution produced for the header (`BlockOutcome` of `xone-executor`, without its state diff).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roots {
    pub state_root: B256,
    pub tx_root: B256,
    pub receipt_root: B256,
    pub bloom: Bloom,
    pub gas_used: u64,
}

impl From<&xone_executor::BlockOutcome> for Roots {
    fn from(o: &xone_executor::BlockOutcome) -> Self {
        Self {
            state_root: o.state_root,
            tx_root: o.tx_root,
            receipt_root: o.receipt_root,
            bloom: o.bloom,
            gas_used: o.gas_used,
        }
    }
}

/// `Finalize`: the roots, and the empty uncle hash. No Amsterdam field follows: an XDC header has
/// only `BaseFee` optional at every fork (geth-XDC v3.0.0-testnet-2 `core/types/block.go`).
pub fn assemble(mut h: Header, r: &Roots) -> Header {
    h.state_root = r.state_root;
    h.tx_root = r.tx_root;
    h.receipt_root = r.receipt_root;
    h.bloom = r.bloom;
    h.gas_used = r.gas_used;
    h.uncle_hash = EMPTY_UNCLE_HASH;
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The heap pops heads in the order of the scan it replaced (`min_by` on tip descending, seen
    /// ascending, address ascending), on pseudo-random keys with many ties of tip and time.
    #[test]
    fn heap_order_matches_the_linear_scan() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..50 {
            let mut keys: Vec<Key> = (0..200u8)
                .map(|i| Key {
                    tip: u128::from(next() % 5),
                    seen: next() % 4,
                    addr: Address::with_last_byte(i),
                })
                .collect();
            let mut heap: BinaryHeap<Key> = keys.iter().copied().collect();
            while !keys.is_empty() {
                let i = (0..keys.len())
                    .min_by(|&i, &j| {
                        let (a, b) = (&keys[i], &keys[j]);
                        b.tip
                            .cmp(&a.tip)
                            .then(a.seen.cmp(&b.seen))
                            .then(a.addr.cmp(&b.addr))
                    })
                    .expect("non-empty");
                assert_eq!(heap.pop(), Some(keys.swap_remove(i)));
            }
            assert!(heap.is_empty());
        }
    }

    /// An XDC header has only `BaseFee` optional at every fork: the builder emits no Amsterdam field
    /// (geth-XDC v3.0.0-testnet-2 `core/types/block.go`).
    #[test]
    fn assembled_header_has_no_post_base_fee_field() {
        let r = Roots {
            state_root: B256::with_last_byte(1),
            tx_root: B256::with_last_byte(2),
            receipt_root: B256::with_last_byte(3),
            bloom: Bloom::ZERO,
            gas_used: 0,
        };
        let h = assemble(Header::default(), &r);
        assert!(h.withdrawals_hash.is_none() && h.block_access_list_hash.is_none());
        assert!(h.blob_gas_used.is_none() && h.excess_blob_gas.is_none());
        assert!(h.requests_hash.is_none() && h.parent_beacon_root.is_none());
        assert!(h.slot_number.is_none());
    }
}
