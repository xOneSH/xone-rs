//! One account's transactions by nonce: geth `list` and `SortedMap` (`core/txpool/legacypool/list.go`).
//! `strict` (pending) means nonces are contiguous: removing one demotes everything above it.

use super::PoolTx;
use alloy_primitives::U256;
use std::{collections::BTreeMap, sync::Arc};

/// EIP-4844 transaction type.
const BLOB_TX_TYPE: u8 = 3;
/// geth blobpool's default replacement bump, in percent (`blobpool/config.go` `PriceBump`).
pub const BLOB_PRICE_BUMP: u64 = 100;

pub(crate) type Tx = Arc<PoolTx>;

/// What [`List::add`] did (geth returns `(inserted, old)`).
pub(super) enum Add {
    Rejected,
    Inserted(Option<Tx>),
}

pub(crate) struct List {
    strict: bool,
    txs: BTreeMap<u64, Tx>,
    /// Sum of the costs of the stored transactions. geth `totalcost`.
    total: U256,
}

impl List {
    pub(super) fn new(strict: bool) -> Self {
        Self {
            strict,
            txs: BTreeMap::new(),
            total: U256::ZERO,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.txs.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    pub(super) fn get(&self, nonce: u64) -> Option<&Tx> {
        self.txs.get(&nonce)
    }

    pub(super) fn contains(&self, nonce: u64) -> bool {
        self.txs.contains_key(&nonce)
    }

    pub(super) fn total_cost(&self) -> U256 {
        self.total
    }

    pub(super) fn last(&self) -> Option<&Tx> {
        self.txs.last_key_value().map(|(_, t)| t)
    }

    pub(super) fn flatten(&self) -> Vec<Tx> {
        self.txs.values().cloned().collect()
    }

    fn sub(&mut self, txs: &[Tx]) {
        for t in txs {
            // geth panics on underflow (`list.go:496-505`); a saturating subtraction cannot crash the node.
            self.total = self.total.saturating_sub(t.cost().unwrap_or(U256::MAX));
        }
    }

    /// Replace rule, `list.go:303-364`: a special transaction takes the nonce of a regular one at any price,
    /// a regular one never takes a special one's; otherwise both the fee cap and the tip must rise by
    /// `bump` percent, and each must be higher than before.
    pub(super) fn add(&mut self, tx: &Tx, bump: u64) -> Add {
        let old = self.txs.get(&tx.tx.nonce).cloned();
        if let Some(o) = &old {
            if o.is_special() && !tx.is_special() {
                return Add::Rejected;
            }
            // geth blobpool: a blob transaction and a non-blob one never replace each
            // other, and a blob replacement raises every fee cap, the blob fee cap included, by
            // at least BLOB_PRICE_BUMP percent (`blobpool.go` `validateTx`, default 100).
            let blob = (o.tx.ty == BLOB_TX_TYPE, tx.tx.ty == BLOB_TX_TYPE);
            if blob.0 != blob.1 {
                return Add::Rejected;
            }
            let bump = if blob.1 {
                bump.max(BLOB_PRICE_BUMP)
            } else {
                bump
            };
            if !tx.is_special() || o.is_special() {
                if o.fee_cap() >= tx.fee_cap() || o.tip_cap() >= tx.tip_cap() {
                    return Add::Rejected;
                }
                let pct = U256::from(100u64.saturating_add(bump));
                let hundred = U256::from(100u64);
                let thr_fee = U256::from(o.fee_cap()).saturating_mul(pct) / hundred;
                let thr_tip = U256::from(o.tip_cap()).saturating_mul(pct) / hundred;
                if U256::from(tx.fee_cap()) < thr_fee || U256::from(tx.tip_cap()) < thr_tip {
                    return Add::Rejected;
                }
                if blob.1 {
                    let (ob, nb) = (
                        o.tx.blob_fee_cap.unwrap_or(0),
                        tx.tx.blob_fee_cap.unwrap_or(0),
                    );
                    let thr_blob = U256::from(ob).saturating_mul(pct) / hundred;
                    if nb <= ob || U256::from(nb) < thr_blob {
                        return Add::Rejected;
                    }
                }
            }
        }
        let Some(cost) = tx.cost() else {
            return Add::Rejected;
        };
        let Some(total) = self.total.checked_add(cost) else {
            return Add::Rejected;
        };
        self.total = total;
        if let Some(o) = &old {
            self.sub(std::slice::from_ref(o));
        }
        self.txs.insert(tx.tx.nonce, tx.clone());
        Add::Inserted(old)
    }

    /// Insert without the replace rule (`promoteSpecialTx`, `legacypool.go:793-837`). Unlike geth it
    /// keeps `total` right: geth leaves a special transaction's cost out and panics on its removal.
    pub(super) fn put_special(&mut self, tx: &Tx) -> Option<Tx> {
        let old = self.txs.insert(tx.tx.nonce, tx.clone());
        if let Some(o) = &old {
            self.sub(std::slice::from_ref(o));
        }
        self.total = self.total.saturating_add(tx.cost().unwrap_or(U256::MAX));
        old
    }

    /// Remove every transaction with a nonce below `threshold` (`list.go:366-370`).
    pub(super) fn forward(&mut self, threshold: u64) -> Vec<Tx> {
        let keep = self.txs.split_off(&threshold);
        let removed: Vec<Tx> = std::mem::replace(&mut self.txs, keep)
            .into_values()
            .collect();
        self.sub(&removed);
        removed
    }

    /// Remove what the account can no longer pay (cost above `cost_limit`) or the block cannot hold
    /// (gas above `gas_limit`); a strict list also hands back everything above the lowest removed
    /// nonce as `invalids`, which the caller re-queues (`list.go:385-431`).
    ///
    /// A transaction to a registered TRC21 token is paid from the token's fee capacity too: it
    /// stays while `cost_limit + capacity` covers its cost at the TRC21 gas price (`list.go:397-408`).
    pub(super) fn filter(
        &mut self,
        cost_limit: U256,
        gas_limit: u64,
        trc21: &super::Trc21Fees,
    ) -> (Vec<Tx>, Vec<Tx>) {
        let bad = |t: &Tx| {
            if t.tx.gas > gas_limit {
                return true;
            }
            // EIP-8141: the payer, not always the sender, holds the pre-charge
            // (`Pool::revalidate_frames`).
            if t.tx.frame.is_some() {
                return false;
            }
            if let Some((cap, cost)) = trc21.cost(t) {
                return cost.is_none_or(|c| cost_limit.saturating_add(cap) < c);
            }
            t.cost().is_none_or(|c| c > cost_limit)
        };
        let removed: Vec<Tx> = self.txs.values().filter(|t| bad(t)).cloned().collect();
        if removed.is_empty() {
            return (Vec::new(), Vec::new());
        }
        for t in &removed {
            self.txs.remove(&t.tx.nonce);
        }
        let mut invalids = Vec::new();
        if self.strict {
            let lowest = removed.iter().map(|t| t.tx.nonce).min().unwrap_or(u64::MAX);
            let above = self.txs.split_off(&lowest.saturating_add(1));
            invalids = above.into_values().collect();
        }
        self.sub(&removed);
        self.sub(&invalids);
        (removed, invalids)
    }

    /// Keep the `threshold` lowest nonces; return the rest, highest first (`list.go:433-438`).
    pub(super) fn cap(&mut self, threshold: usize) -> Vec<Tx> {
        let mut drops = Vec::new();
        while self.txs.len() > threshold {
            if let Some((_, t)) = self.txs.pop_last() {
                drops.push(t);
            }
        }
        self.sub(&drops);
        drops
    }

    /// `list.go:442-460`: remove the entry at the nonce of `tx` (whichever transaction it holds) and
    /// charge `tx`'s cost; a strict list returns what that leaves non-executable.
    pub(super) fn remove(&mut self, tx: &Tx) -> (bool, Vec<Tx>) {
        let nonce = tx.tx.nonce;
        if self.txs.remove(&nonce).is_none() {
            return (false, Vec::new());
        }
        self.sub(std::slice::from_ref(tx));
        if self.strict {
            let above: Vec<Tx> = self
                .txs
                .split_off(&nonce.saturating_add(1))
                .into_values()
                .collect();
            self.sub(&above);
            return (true, above);
        }
        (true, Vec::new())
    }

    /// The run of consecutive nonces that starts at the lowest one, if that is at or below `start`
    /// (`list.go:212-230`). Removed from the list.
    pub(super) fn ready(&mut self, start: u64) -> Vec<Tx> {
        let mut out = Vec::new();
        let Some(mut next) = self.txs.keys().next().copied() else {
            return out;
        };
        if next > start {
            return out;
        }
        while let Some(t) = self.txs.remove(&next) {
            out.push(t);
            next = next.saturating_add(1);
        }
        self.sub(&out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, Bytes, B256};

    fn tx(ty: u8, fee: u128, tip: u128, blob_fee: Option<u128>) -> Tx {
        Arc::new(PoolTx {
            hash: B256::with_last_byte(u8::try_from(fee % 251).unwrap()),
            size: 120,
            tx: xone_executor::tx::Tx {
                ty,
                chain_id: Some(560_048),
                nonce: 0,
                gas_price: U256::from(fee),
                priority_fee: Some(U256::from(tip)),
                gas: 21_000,
                to: Some(Address::repeat_byte(9)),
                value: U256::ZERO,
                data: Bytes::new(),
                access_list: vec![],
                from: Address::repeat_byte(1),
                blob_fee_cap: blob_fee,
                blob_hashes: if ty == BLOB_TX_TYPE {
                    vec![B256::repeat_byte(1)]
                } else {
                    vec![]
                },
                authorizations: vec![],
                authorities: vec![],
                frame: None,
            },
            pq: None,
        })
    }

    fn replaces(old: &Tx, new: &Tx, bump: u64) -> bool {
        let mut l = List::new(true);
        assert!(matches!(l.add(old, bump), Add::Inserted(None)));
        matches!(l.add(new, bump), Add::Inserted(Some(_)))
    }

    /// geth blobpool replacement rules on top of the legacy 10 % bump.
    #[test]
    fn a_blob_replacement_doubles_every_fee_cap_and_never_crosses_types() {
        let old = tx(3, 100, 10, Some(50));
        // 10 % is enough for a regular transaction, not for a blob one
        assert!(!replaces(&old, &tx(3, 110, 11, Some(55)), 10));
        assert!(replaces(&old, &tx(3, 200, 20, Some(100)), 10));
        // the blob fee cap must double too
        assert!(!replaces(&old, &tx(3, 200, 20, Some(99)), 10));
        // a blob and a non-blob transaction never replace each other
        assert!(!replaces(&old, &tx(2, 1_000, 100, None), 10));
        assert!(!replaces(
            &tx(2, 100, 10, None),
            &tx(3, 1_000, 100, Some(500)),
            10
        ));
    }

    /// XDC unchanged: a regular (non-blob) replacement still needs only the configured bump.
    #[test]
    fn a_regular_replacement_keeps_the_configured_bump() {
        assert!(replaces(&tx(0, 100, 100, None), &tx(0, 110, 110, None), 10));
        assert!(!replaces(
            &tx(0, 100, 100, None),
            &tx(0, 109, 109, None),
            10
        ));
        assert!(replaces(&tx(2, 100, 10, None), &tx(2, 110, 11, None), 10));
    }

    #[derive(Debug, Clone)]
    enum Op {
        Add {
            nonce: u64,
            fee: u128,
            tip: u128,
            value: u64,
            special: bool,
        },
        PutSpecial(u64),
        Forward(u64),
        Filter(u64, u64),
        Cap(usize),
        Remove(u64),
        Ready(u64),
    }

    fn op() -> impl proptest::strategy::Strategy<Value = Op> {
        use proptest::prelude::*;
        prop_oneof![
            4 => (0u64..6, 1u128..2_000, 0u128..2_000, 0u64..1_000_000, any::<bool>()).prop_map(
                |(nonce, fee, tip, value, special)| Op::Add { nonce, fee, tip: tip.min(fee), value, special }
            ),
            1 => (0u64..6).prop_map(Op::PutSpecial),
            1 => (0u64..6).prop_map(Op::Forward),
            1 => (0u64..50_000_000, 20_000u64..22_000).prop_map(|(c, g)| Op::Filter(c, g)),
            1 => (0usize..6).prop_map(Op::Cap),
            1 => (0u64..6).prop_map(Op::Remove),
            1 => (0u64..6).prop_map(Op::Ready),
        ]
    }

    fn at(nonce: u64, fee: u128, tip: u128, value: u64, special: bool, gas: u64) -> Tx {
        let mut t = (*tx(2, fee, tip, None)).clone();
        t.tx.nonce = nonce;
        t.tx.value = U256::from(value);
        t.tx.gas = gas;
        if special {
            t.tx.to = Some(xone_evm::route::BLOCK_SIGNERS);
        }
        Arc::new(t)
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(10_000))]

        /// Invariants 33 and 34 of the txpool audit over random operation sequences: `total` is the sum of the
        /// stored costs after every step; an accepted replace raised the fee cap and the tip each by
        /// at least `bump` percent (floored, as geth) (or was a special one over a regular one); `add` never displaces a
        /// special transaction with a regular one.
        #[test]
        fn list_total_and_replace_rule_hold(
            strict in proptest::prelude::any::<bool>(),
            bump in 0u64..120,
            ops in proptest::collection::vec(op(), 1..40),
        ) {
            let mut l = List::new(strict);
            for (i, op) in ops.into_iter().enumerate() {
                let gas = if i % 2 == 0 { 21_000 } else { 21_500 };
                match op {
                    Op::Add { nonce, fee, tip, value, special } => {
                        let new = at(nonce, fee, tip, value, special, gas);
                        let old = l.get(nonce).cloned();
                        if let (Add::Inserted(Some(o)), Some(prev)) = (l.add(&new, bump), old) {
                            proptest::prop_assert!(Arc::ptr_eq(&o, &prev));
                            proptest::prop_assert!(!prev.is_special() || new.is_special(), "special displaced");
                            if !new.is_special() || prev.is_special() {
                                // geth floors the threshold (`list.go:337-345`, `Div(100)`)
                                let pct = u128::from(100 + bump);
                                proptest::prop_assert!(new.fee_cap() > prev.fee_cap() && new.tip_cap() > prev.tip_cap());
                                proptest::prop_assert!(new.fee_cap() >= prev.fee_cap() * pct / 100, "fee under-bump");
                                proptest::prop_assert!(new.tip_cap() >= prev.tip_cap() * pct / 100, "tip under-bump");
                            }
                        }
                    }
                    Op::PutSpecial(n) => {
                        l.put_special(&at(n, 7, 0, 0, true, gas));
                    }
                    Op::Forward(n) => {
                        l.forward(n);
                    }
                    Op::Filter(c, g) => {
                        l.filter(U256::from(c), g, &super::super::Trc21Fees::default());
                    }
                    Op::Cap(n) => {
                        l.cap(n);
                    }
                    Op::Remove(n) => {
                        if let Some(t) = l.get(n).cloned() {
                            l.remove(&t);
                        }
                    }
                    Op::Ready(n) => {
                        l.ready(n);
                    }
                }
                let sum = l.flatten().iter().fold(U256::ZERO, |a, t| a + t.cost().unwrap());
                proptest::prop_assert_eq!(l.total_cost(), sum);
            }
        }
    }
}
