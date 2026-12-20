//! `xone-replay run --exec.diff`: every transaction of every replayed block also runs on
//! `xone_evm::api::run_tx`, on revm and on evm2, and the two results are compared. Both engines get
//! the same input: the state before the transaction as the block executor holds it (the parent
//! state plus the executor's own per-transaction diffs before it, `BlockOutcome::tx_diffs`), the
//! block's author, fee owner and TRC21 token capacities. The block itself is still verified on the
//! executor (revm), so this shadow never changes what the replay accepts.
//!
//! What it proves is engine parity on real chain transactions, not that the api path reproduces the
//! block: the executor's block-level writes before the first transaction and its apply-token
//! probes are not modelled. [`Shadow::api_gas_off_block`] counts the transactions whose revm api
//! gas differs from the executor's receipt, so that gap stays visible.

use std::collections::BTreeMap;

/// The engine comparison of a run.
#[derive(Debug, Default)]
pub struct Shadow {
    /// Transactions seen in the replayed blocks.
    pub txs: u64,
    /// Transactions both engines ran with the same result, logs and state changes.
    pub agree: u64,
    /// Transactions both engines rejected, with the same verdict.
    pub both_rejected: u64,
    /// Transactions not compared, by reason.
    pub skipped: BTreeMap<String, u64>,
    /// Transactions whose two results differ, in block order.
    pub divergences: Vec<TxDivergence>,
    /// Compared transactions whose revm api gas differs from the executor's receipt gas.
    pub api_gas_off_block: u64,
    /// Transactions evm2 handed to revm, by the wide-balance guard's reason. Traced, such
    /// a transaction is traced on revm.
    pub wide_fallbacks: BTreeMap<String, u64>,
    /// With `--exec.trace`: agreeing transactions whose `callTracer` trees were compared too.
    pub traced: u64,
}

/// One transaction the two engines ran differently.
#[derive(Debug, Clone)]
pub struct TxDivergence {
    pub block: u64,
    pub index: usize,
    pub detail: String,
}

impl Shadow {
    /// One line per figure, for the run summary.
    pub fn summary(&self) -> String {
        let skipped: u64 = self.skipped.values().sum();
        let mut s = format!(
            "exec.diff: {} tx(s), {} agree, {} rejected by both, {} skipped, {} divergence(s); revm api gas differs from the block receipt on {}",
            self.txs,
            self.agree,
            self.both_rejected,
            skipped,
            self.divergences.len(),
            self.api_gas_off_block
        );
        if self.traced > 0 {
            s.push_str(&format!(
                "\nexec.diff: callTracer trees compared on {} tx(s)",
                self.traced
            ));
        }
        for (why, n) in &self.wide_fallbacks {
            s.push_str(&format!(
                "\nexec.diff: handed to revm by the wide-balance guard {n} x {why}"
            ));
        }
        for (why, n) in &self.skipped {
            s.push_str(&format!("\nexec.diff: skipped {n} x {why}"));
        }
        for d in self.divergences.iter().take(20) {
            s.push_str(&format!(
                "\nexec.diff: DIVERGENCE block {} tx {}: {}",
                d.block, d.index, d.detail
            ));
        }
        s
    }
}

#[cfg(feature = "evm2-backend")]
pub use run::block;

#[cfg(feature = "evm2-backend")]
mod run {
    use super::{Shadow, TxDivergence};
    use crate::{cache::Block, chain::Chain};
    use alloy_primitives::{Address, Bytes, B256, U256};
    use std::{collections::BTreeMap, convert::Infallible};
    use xone_chainspec::ChainSpec;
    use xone_evm::{
        api::{self, AccountView, Auth, Engine, ExecError, ExecResult, TxInput},
        fees,
        route::{route, Route},
        spec::XdcBlock,
    };
    use xone_executor::{trace::CallTracer, tx, BlockOutcome, Env};
    use xone_primitives::WideBalance;
    use xone_state::{
        system_contracts::{trc21_issuer, validator_0x88},
        Account, StateDiff, StateRead,
    };

    /// The state before one transaction: the parent view under the block's diffs so far.
    struct Pre<'a, V> {
        view: &'a V,
        diff: &'a StateDiff,
        codes: [&'a BTreeMap<B256, Bytes>; 2],
        chain: &'a Chain,
    }

    impl<V: StateRead> Pre<'_, V> {
        fn get(&self, a: Address) -> Option<Account> {
            match self.diff.accounts.get(&a) {
                Some(v) => v.clone(),
                None => self.view.account(a),
            }
        }

        fn slot(&self, a: Address, k: B256) -> U256 {
            if let Some(v) = self.diff.storage.get(&(a, k)) {
                return *v;
            }
            if self.diff.wiped.contains(&a) || matches!(self.diff.accounts.get(&a), Some(None)) {
                return U256::ZERO;
            }
            self.view.storage(a, k)
        }
    }

    impl<V: StateRead> StateRead for Pre<'_, V> {
        fn account(&self, a: Address) -> Option<Account> {
            self.get(a)
        }
        fn storage(&self, a: Address, k: B256) -> U256 {
            self.slot(a, k)
        }
    }

    impl<V: StateRead> api::State for &Pre<'_, V> {
        type Error = Infallible;

        fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
            Ok(self.get(a).map(|x| AccountView {
                balance: x.balance.low(),
                nonce: x.nonce,
                code_hash: x.code_hash,
                code: None,
            }))
        }
        fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
            Ok(self
                .codes
                .iter()
                .find_map(|c| c.get(&h).cloned())
                .unwrap_or_else(Bytes::new))
        }
        fn storage(&mut self, a: Address, k: U256) -> Result<U256, Infallible> {
            Ok(self.slot(a, B256::from(k)))
        }
        fn block_hash(&mut self, n: u64) -> Result<B256, Infallible> {
            Ok(self.chain.hash_of(n).unwrap_or(B256::ZERO))
        }
    }

    fn skip(out: &mut Shadow, why: impl Into<String>) {
        *out.skipped.entry(why.into()).or_default() += 1;
    }

    type Run = Result<(ExecResult, api::StateDiff), ExecError<Infallible>>;

    /// What differs between the two runs, or `None` when they agree.
    fn compare(a: &Run, b: &Run) -> Option<String> {
        match (a, b) {
            (Ok((ra, da)), Ok((rb, db))) => {
                let head = |r: &ExecResult| {
                    (
                        r.gas_used,
                        r.execution_gas,
                        r.state_gas,
                        r.success,
                        r.created,
                    )
                };
                if head(ra) != head(rb) {
                    return Some(format!(
                        "(gas, execution, state, success, created) revm {:?} evm2 {:?}",
                        head(ra),
                        head(rb)
                    ));
                }
                if ra.logs != rb.logs {
                    return Some(format!("logs revm {:?} evm2 {:?}", ra.logs, rb.logs));
                }
                let keys: std::collections::BTreeSet<_> = da.keys().chain(db.keys()).collect();
                for k in keys {
                    let (x, y) = (da.get(k), db.get(k));
                    if x != y {
                        return Some(format!("account {k}: revm {x:?} evm2 {y:?}"));
                    }
                }
                None
            }
            (Err(ExecError::Rejected(_)), Err(ExecError::Rejected(_))) => None,
            (a, b) => Some(format!("revm {} evm2 {}", verdict(a), verdict(b))),
        }
    }

    fn verdict(r: &Run) -> String {
        match r {
            Ok((x, _)) => format!("ran (gas {}, success {})", x.gas_used, x.success),
            Err(ExecError::Rejected(m)) => format!("rejected: {m}"),
            Err(ExecError::Unsupported(m)) => format!("unsupported: {m}"),
            Err(ExecError::Database(e)) => match *e {},
        }
    }

    /// The api form of a decoded transaction; `Err` names why it has none.
    fn input(
        spec: &ChainSpec,
        t: &tx::Tx,
        token: bool,
        token_price: u128,
    ) -> Result<TxInput, &'static str> {
        if t.frame.is_some() {
            return Err("a frame transaction (EIP-8141) has no api form");
        }
        // an authorization whose signer does not recover is `None`: evm2 and revm skip only it
        let authorizations = t
            .authorizations
            .iter()
            .map(|a| Auth {
                chain_id: a.chain_id,
                address: a.address,
                nonce: a.nonce,
                authority: tx::recover_authority(a),
            })
            .collect();
        let gas_price = if token {
            token_price
        } else {
            t.gas_price_u128()
        };
        Ok(TxInput {
            ty: t.ty,
            caller: t.from,
            to: t.to,
            value: t.value,
            data: t.data.clone(),
            nonce: t.nonce,
            gas_limit: t.gas,
            gas_price,
            priority_fee: if token {
                t.priority_fee.map(|_| token_price)
            } else {
                t.priority_fee_u128()
            },
            chain_id: (t.ty >= 1).then_some(spec.chain_id),
            access_list: t
                .access_list
                .iter()
                .map(|i| (i.address, i.keys.clone()))
                .collect(),
            authorizations,
            token_fee: None,
            blob_hashes: t.blob_hashes.clone(),
            max_fee_per_blob_gas: t.blob_fee_cap.unwrap_or(0),
        })
    }

    /// Runs and compares every transaction of the verified block `b` (outcome `o`, executed on
    /// `view`, the parent state).
    pub fn block<V: StateRead>(
        spec: &ChainSpec,
        view: &V,
        chain: &Chain,
        b: &Block,
        o: &BlockOutcome,
        trace: bool,
        out: &mut Shadow,
    ) -> Result<(), String> {
        let h = &b.header;
        let n = h.number;
        let txs = &b.body.transactions;
        out.txs += txs.len() as u64;
        let Some(tx_diffs) = o.tx_diffs.as_ref().filter(|d| d.len() == txs.len()) else {
            for _ in txs {
                skip(
                    out,
                    "the executor kept no per-transaction diffs for the block",
                );
            }
            return Ok(());
        };
        let rules = xone_evm::spec::rules_at(spec, n, h.timestamp, h.difficulty)
            .map_err(|e| format!("block {n}: {e}"))?;
        let author = fees::block_author(spec, h).map_err(|e| format!("block {n}: {e}"))?;
        let base_fee = h
            .base_fee
            .map(u64::try_from)
            .transpose()
            .map_err(|_| format!("block {n}: base fee above 2^64"))?;
        let block = XdcBlock {
            number: n,
            timestamp: h.timestamp,
            beneficiary: author,
            gas_limit: h.gas_limit,
            difficulty: h.difficulty,
            base_fee,
            prevrandao: Some(h.mix_digest),
            excess_blob_gas: h.excess_blob_gas,
            blob_base_fee: None,
            slot_num: h.slot_number.unwrap_or(0),
        };
        let owner_start = if rules.fee_to_owner {
            validator_0x88::candidate_owner(view, author)
        } else {
            None
        };
        let owner_per_tx = rules.fee_to_owner && spec.coinbase_owner_per_tx.is_active(n);
        let mut tokens = trc21_issuer::capacities(view, trc21_issuer::issuer(spec));
        let token_price = fees::trc21_gas_price(spec, n);
        let mut before = StateDiff::default();
        for (index, raw) in txs.iter().enumerate() {
            let step = tx_diffs.get(index).cloned().unwrap_or_default();
            let t = match tx::decode(raw, spec.chain_id) {
                Ok(t) => t,
                Err(_) => {
                    skip(out, "a transaction that does not decode on its own");
                    before = before.then(&step);
                    continue;
                }
            };
            if matches!(route(&rules, t.to), Route::SignTx | Route::XdcxEmpty) {
                skip(
                    out,
                    "a sign or XDCx empty transaction (no EVM, geth RouteTransaction)",
                );
                before = before.then(&step);
                continue;
            }
            let pre = Pre {
                view,
                diff: &before,
                codes: [&chain.codes, &o.codes],
                chain,
            };
            let token = t.to.and_then(|to| tokens.get(&to).map(|c| (to, *c)));
            let mut input = match input(spec, &t, token.is_some(), token_price) {
                Ok(i) => i,
                Err(why) => {
                    skip(out, why);
                    before = before.then(&step);
                    continue;
                }
            };
            input.token_fee = token.map(|(_, c)| c);
            let owner = if owner_per_tx {
                validator_0x88::candidate_owner(&pre, author)
            } else {
                owner_start
            };
            let mut wide: BTreeMap<Address, WideBalance> = chain.wide.clone();
            for (a, acc) in &before.accounts {
                match acc {
                    Some(x) if x.balance.is_wide() => wide.insert(*a, x.balance.clone()),
                    _ => wide.remove(a),
                };
            }
            let go = |engine, tracer: Option<&mut CallTracer>| {
                let w = wide.iter().map(|(a, b)| (*a, b.clone()));
                let (rules, input) = (rules.clone(), &input);
                match tracer {
                    None => api::run_tx_routed(engine, &pre, spec, rules, &block, owner, w, input),
                    Some(t) => api::run_tx_routed_traced(
                        engine, &pre, spec, rules, &block, owner, w, input, t,
                    ),
                }
            };
            let mut tracers =
                trace.then(|| (CallTracer::new(false, true), CallTracer::new(false, true)));
            let (ta, te) = match tracers.as_mut() {
                Some((x, y)) => (Some(x), Some(y)),
                None => (None, None),
            };
            let a = go(Engine::Revm, ta).result;
            let routed = go(Engine::Evm2, te);
            if let Some(t) = &routed.fallback {
                *out.wide_fallbacks.entry(t.name().into()).or_default() += 1;
            }
            let e = routed.result;
            match (&a, &e) {
                (Err(ExecError::Unsupported(x)), Err(ExecError::Unsupported(y))) if x == y => {
                    skip(out, format!("unsupported on both engines: {x}"));
                }
                _ => match compare(&a, &e).or_else(|| {
                    let (Some((x, y)), Ok((r, _))) = (tracers.as_mut(), &a) else {
                        return None;
                    };
                    let (x, y) = (
                        x.finish(input.gas_limit, r.gas_used),
                        y.finish(input.gas_limit, r.gas_used),
                    );
                    (x != y).then(|| format!("callTrace revm {x:?} evm2 {y:?}"))
                }) {
                    Some(detail) => out.divergences.push(TxDivergence {
                        block: n,
                        index,
                        detail,
                    }),
                    None if a.is_err() => out.both_rejected += 1,
                    None => {
                        out.agree += 1;
                        out.traced += u64::from(trace);
                    }
                },
            }
            if let (Ok((r, _)), Some(receipt)) = (&a, o.receipts.get(index)) {
                out.api_gas_off_block += u64::from(r.gas_used != receipt.gas_used);
                if let Some((to, capacity)) = token {
                    let fee = U256::from(r.gas_used) * U256::from(token_price);
                    tokens.insert(to, capacity.saturating_sub(fee));
                }
            }
            before = before.then(&step);
        }
        Ok(())
    }
}
