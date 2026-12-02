//! Why a transaction is where it is in the pool: a read-only diagnosis from the pool and
//! the head state, by the same rules the queue promotes and drops by (`Queue::promote_executables`,
//! `List::filter`).

use std::collections::{BTreeMap, VecDeque};

use alloy_primitives::{B256, U256};
use xone_state::StateRead;

use super::{list::Tx, Pool};

/// Replaced hashes kept for [`Diagnosis::Replaced`]; the oldest are forgotten first.
pub const REPLACED_KEPT: usize = 4096;

/// What a transaction hash is to the pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Diagnosis {
    /// Not in the pool and not a recent replacement (it may be mined, dropped or never seen).
    Unknown,
    /// Replaced in the pool by `by` (same sender and nonce, a higher price).
    Replaced {
        by: B256,
    },
    /// Executable: goes into the next block the gas and the ordering allow.
    Pending,
    Queued(Queued),
}

/// Why a queued transaction is not executable yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Queued {
    /// Its nonce is below the account's: the next promotion drops it.
    NonceTooLow { account_nonce: u64 },
    /// No transaction in the pool has nonce `missing`, between the next executable nonce
    /// `expected` and its own.
    NonceGap { expected: u64, missing: u64 },
    /// Every predecessor is in the queue; the one at `nonce` is not executable yet.
    Ancestor { nonce: u64 },
    /// Its gas is above the gas limit of the head block.
    GasLimit { gas: u64, limit: u64 },
    /// Its cost (gas * fee cap + value, or the TRC21 cost less the token's fee capacity) is above
    /// the sender's balance.
    Funds { cost: U256, balance: U256 },
    /// Nothing holds it back: the next promotion moves it to pending.
    Promotable,
}

impl Queued {
    /// The stable reason code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NonceTooLow { .. } => "nonce_too_low",
            Self::NonceGap { .. } => "nonce_gap",
            Self::Ancestor { .. } => "ancestor_queued",
            Self::GasLimit { .. } => "gas_limit",
            Self::Funds { .. } => "insufficient_funds",
            Self::Promotable => "promotable",
        }
    }
}

/// Bounded `replaced hash -> replacement` record.
#[derive(Debug, Default)]
pub(crate) struct Replaced {
    by: BTreeMap<B256, B256>,
    order: VecDeque<B256>,
}

impl Replaced {
    pub(crate) fn note(&mut self, old: B256, new: B256) {
        if self.by.insert(old, new).is_none() {
            self.order.push_back(old);
        }
        while self.order.len() > REPLACED_KEPT {
            if let Some(h) = self.order.pop_front() {
                self.by.remove(&h);
            }
        }
    }

    /// The live replacement of `h`, following a chain of replacements.
    fn get(&self, h: &B256) -> Option<B256> {
        let mut at = *self.by.get(h)?;
        for _ in 0..self.order.len() {
            match self.by.get(&at) {
                Some(n) => at = *n,
                None => break,
            }
        }
        Some(at)
    }
}

impl Pool {
    /// Why `hash` is where it is. Read-only apart from the nonce cache of the head.
    pub fn diagnose<S: StateRead>(&mut self, state: &S, hash: &B256) -> Diagnosis {
        match self.status(hash) {
            super::Status::Pending => return Diagnosis::Pending,
            super::Status::Queued => {}
            super::Status::Unknown => {
                return match self.replaced.get(hash) {
                    Some(by) => Diagnosis::Replaced { by },
                    None => Diagnosis::Unknown,
                }
            }
        }
        let Some(tx) = self.all.get(hash).cloned() else {
            return Diagnosis::Unknown;
        };
        Diagnosis::Queued(self.queued_reason(state, &tx))
    }

    fn queued_reason<S: StateRead>(&mut self, state: &S, tx: &Tx) -> Queued {
        let from = tx.from();
        let (account_nonce, balance) = state.account(from).map_or((0, U256::ZERO), |a| {
            (a.nonce, a.balance.to_u256().unwrap_or(U256::MAX))
        });
        let n = tx.tx.nonce;
        if n < account_nonce {
            return Queued::NonceTooLow { account_nonce };
        }
        let limit = self.head.gas_limit;
        if tx.tx.gas > limit {
            return Queued::GasLimit {
                gas: tx.tx.gas,
                limit,
            };
        }
        let short = match self.trc21.cost(tx) {
            Some((cap, cost)) => {
                let cost = cost.unwrap_or(U256::MAX);
                (balance.saturating_add(cap) < cost).then(|| cost.saturating_sub(cap))
            }
            None => {
                let cost = tx.cost().unwrap_or(U256::MAX);
                (cost > balance).then_some(cost)
            }
        };
        if let Some(cost) = short {
            return Queued::Funds { cost, balance };
        }
        let expected = self.nonces.get(state, from);
        if n > expected {
            let q = self.queue.get(&from);
            return match (expected..n).find(|k| !q.is_some_and(|l| l.contains(*k))) {
                Some(missing) => Queued::NonceGap { expected, missing },
                None => Queued::Ancestor { nonce: expected },
            };
        }
        Queued::Promotable
    }
}
