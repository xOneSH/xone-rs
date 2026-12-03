//! Sequential calls that keep their writes in a throw-away overlay. The base
//! view is never mutated.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    sync::atomic::AtomicBool,
    time::Instant,
};

use alloy_primitives::{Address, Bytes, B256, U256};
use xone_chainspec::ChainSpec;
use xone_primitives::Header;
use xone_state::{Account, StateDiff, StateRead};

use crate::{
    call::{
        call_traced_live_with_state, call_traced_with_state, call_with_state, CallError, CallMsg,
        CallResult, Overrides,
    },
    live::{LiveHooks, LiveTxOutcome},
    trace::{TraceKind, TxTrace},
    tx::{self, Tx},
    Env,
};
use xone_consensus::chain::{BlockReader, HeaderView, SignTx};
use xone_primitives::WideBalance;

/// In-memory writes on top of an immutable base view.
pub struct Fork<'a, V> {
    base: &'a V,
    accounts: BTreeMap<Address, Option<Account>>,
    storage: BTreeMap<(Address, B256), U256>,
    wiped: BTreeSet<Address>,
    codes: BTreeMap<B256, Bytes>,
}

impl<'a, V: StateRead> Fork<'a, V> {
    pub fn new(base: &'a V) -> Self {
        Self {
            base,
            accounts: BTreeMap::new(),
            storage: BTreeMap::new(),
            wiped: BTreeSet::new(),
            codes: BTreeMap::new(),
        }
    }

    pub fn apply(&mut self, diff: StateDiff, codes: BTreeMap<B256, Bytes>) {
        for (a, acc) in diff.accounts {
            if acc.is_none() {
                self.wiped.insert(a);
                self.storage.retain(|(x, _), _| *x != a);
            }
            self.accounts.insert(a, acc);
        }
        for (k, v) in diff.storage {
            self.storage.insert(k, v);
        }
        self.codes.extend(codes);
    }

    pub fn code(&self, hash: B256) -> Option<&Bytes> {
        self.codes.get(&hash)
    }
}

impl<V: StateRead> StateRead for Fork<'_, V> {
    fn account(&self, address: Address) -> Option<Account> {
        match self.accounts.get(&address) {
            Some(a) => a.clone(),
            None => self.base.account(address),
        }
    }

    fn storage(&self, address: Address, slot: B256) -> U256 {
        if let Some(v) = self.storage.get(&(address, slot)) {
            *v
        } else if self.wiped.contains(&address) {
            U256::ZERO
        } else {
            self.base.storage(address, slot)
        }
    }

    fn root_with(&self, diff: &StateDiff) -> Result<B256, xone_state::Missing> {
        let mut merged = StateDiff {
            accounts: self.accounts.clone(),
            storage: self.storage.clone(),
            wiped: self.wiped.clone(),
        };
        for (a, acc) in &diff.accounts {
            if acc.is_none() {
                merged.wiped.insert(*a);
                merged.storage.retain(|(x, _), _| *x != *a);
            }
            merged.accounts.insert(*a, acc.clone());
        }
        for (k, v) in &diff.storage {
            merged.storage.insert(*k, *v);
        }
        for a in &diff.wiped {
            merged.wiped.insert(*a);
        }
        self.base.root_with(&merged)
    }
}

/// One simulated block: overrides applied once, then each call sees the writes of the earlier
/// ones. `header` is the block context (overrides already applied by the caller).
#[derive(Clone)]
pub struct SimBlock {
    pub header: Header,
    pub overrides: Overrides,
    pub calls: Vec<CallMsg>,
}

#[derive(Debug, Clone)]
pub struct SimCallOut {
    pub result: CallResult,
}

#[derive(Debug, Clone)]
pub struct SimBlockOut {
    pub calls: Vec<SimCallOut>,
}

/// Run `blocks` in order on a throw-away fork of `view`. Nothing is written to `view`.
/// Env that prefers codes written during the simulation, then `inner`.
struct CodeEnv<'a, E> {
    inner: &'a E,
    extra: BTreeMap<B256, Bytes>,
}

impl<E: BlockReader> BlockReader for CodeEnv<'_, E> {
    fn header(&self, hash: B256, number: u64) -> Option<HeaderView> {
        self.inner.header(hash, number)
    }
    fn sign_txs(&self, hash: B256, number: u64) -> Option<Vec<SignTx>> {
        self.inner.sign_txs(hash, number)
    }
}

impl<E: Env> Env for CodeEnv<'_, E> {
    fn hash_of(&self, number: u64) -> Option<B256> {
        self.inner.hash_of(number)
    }
    fn masternodes_at(&self, checkpoint: u64) -> Option<Vec<Address>> {
        self.inner.masternodes_at(checkpoint)
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        self.inner.wide_balances()
    }
    fn code(&self, hash: B256) -> Option<Bytes> {
        self.extra
            .get(&hash)
            .cloned()
            .or_else(|| self.inner.code(hash))
    }
    fn standby_pool(&self, switch: u64) -> Option<Vec<Address>> {
        self.inner.standby_pool(switch)
    }
    fn burn(&self, number: u64) -> Option<U256> {
        self.inner.burn(number)
    }
}

pub fn simulate<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    env: &E,
    blocks: &[SimBlock],
    cancel: &AtomicBool,
) -> Result<Vec<SimBlockOut>, CallError> {
    let mut fork = Fork::new(view);
    let mut out = Vec::with_capacity(blocks.len());
    for b in blocks {
        apply_overrides(&mut fork, &b.overrides, spec.ethereum_rules)?;
        let mut calls = Vec::with_capacity(b.calls.len());
        for m in &b.calls {
            let env2 = CodeEnv {
                inner: env,
                extra: fork.codes.clone(),
            };
            let (result, diff, codes) = call_with_state(spec, &fork, &b.header, &env2, m, cancel)?;
            fork.apply(diff, codes);
            calls.push(SimCallOut { result });
        }
        out.push(SimBlockOut { calls });
    }
    Ok(out)
}

/// [`simulate`] with every call traced by `kind` (`debug_simulateV1`, `trace_simulateV1`):
/// each block's state overrides, then its calls in order, on one throw-away overlay of `view`.
pub fn simulate_traced<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    env: &E,
    blocks: &[SimBlock],
    kind: TraceKind,
    cancel: &AtomicBool,
) -> Result<Vec<Vec<(CallResult, crate::trace::TxTrace)>>, CallError> {
    let mut fork = Fork::new(view);
    let mut out = Vec::with_capacity(blocks.len());
    for b in blocks {
        apply_overrides(&mut fork, &b.overrides, spec.ethereum_rules)?;
        let mut calls = Vec::with_capacity(b.calls.len());
        for m in &b.calls {
            let env2 = CodeEnv {
                inner: env,
                extra: fork.codes.clone(),
            };
            let (result, trace, diff, codes) =
                call_traced_with_state(spec, &fork, &b.header, &env2, m, kind, cancel)?;
            fork.apply(diff, codes);
            calls.push((result, trace));
        }
        out.push(calls);
    }
    Ok(out)
}

/// [`simulate_traced`] with live step hooks, a JavaScript tracer (`debug_simulateV1`): the
/// tracer re-arms the hooks after each call it finishes; one outcome per call, in order.
#[allow(
    clippy::too_many_arguments,
    reason = "a live run needs the view, environment, blocks, hooks, budget, deadline and cancellation"
)]
pub fn simulate_traced_live<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    env: &E,
    blocks: &[SimBlock],
    hook: Rc<RefCell<dyn LiveHooks>>,
    budget: u64,
    deadline: Option<Instant>,
    cancel: &AtomicBool,
) -> Result<Vec<LiveTxOutcome>, CallError> {
    let mut fork = Fork::new(view);
    let mut out = Vec::new();
    for b in blocks {
        apply_overrides(&mut fork, &b.overrides, spec.ethereum_rules)?;
        for m in &b.calls {
            let env2 = CodeEnv {
                inner: env,
                extra: fork.codes.clone(),
            };
            let (_, outcome, diff, codes) = call_traced_live_with_state(
                spec,
                &fork,
                &b.header,
                &env2,
                m,
                hook.clone(),
                budget,
                deadline,
                cancel,
            )?;
            fork.apply(diff, codes);
            out.push(outcome);
        }
    }
    Ok(out)
}

fn apply_overrides<V: StateRead>(
    fork: &mut Fork<'_, V>,
    o: &Overrides,
    ethereum_rules: bool,
) -> Result<(), CallError> {
    // Account overrides are applied by Overlay via Overrides::apply. Rebuild them onto the fork
    // with a temporary Overlay over the current fork state... Overlay needs Env. Instead, write
    // the declared fields directly.
    for (addr, acc) in &o.accounts {
        // A move-only override must not materialize an empty account at the precompile
        // address: that changes the state root (Hive `ethSimulate-move-two-accounts-to-same`).
        let materialize = acc.nonce.is_some()
            || acc.balance.is_some()
            || acc.code.is_some()
            || acc.state.is_some()
            || acc.state_diff.is_some();
        if materialize {
            let mut cur = fork
                .account(*addr)
                .unwrap_or(xone_state::Account::default());
            if let Some(n) = acc.nonce {
                cur.nonce = n;
            }
            if let Some(b) = acc.balance {
                cur.balance = xone_primitives::WideBalance::from(b);
            }
            if let Some(code) = &acc.code {
                let hash = alloy_primitives::keccak256(code);
                cur.code_hash = hash;
                fork.codes.insert(hash, code.clone());
            }
            fork.accounts.insert(*addr, Some(cur));
            if let Some(slots) = &acc.state {
                fork.wiped.insert(*addr);
                fork.storage.retain(|(a, _), _| *a != *addr);
                for (k, v) in slots {
                    fork.storage.insert((*addr, *k), U256::from_be_bytes(v.0));
                }
            } else if let Some(slots) = &acc.state_diff {
                for (k, v) in slots {
                    fork.storage.insert((*addr, *k), U256::from_be_bytes(v.0));
                }
            }
        }
    }
    crate::set_sim_precompile_moves(sim_precompile_moves(ethereum_rules, o));
    Ok(())
}

/// Precompile relocations of one simulated block. Under `ethereum_rules` an override of a
/// precompile address that does not move it also stops the precompile there, as geth's
/// `StateOverride.Apply` deletes every overridden address from the precompile set: the override
/// code runs instead (execution-apis `ethSimulate-override-precompile-code-without-move`).
/// Such an address is given as `(addr, addr)`. XDC chains keep only the explicit moves.
pub(crate) fn sim_precompile_moves(ethereum_rules: bool, o: &Overrides) -> Vec<(Address, Address)> {
    o.accounts
        .iter()
        .filter_map(|(addr, acc)| match acc.move_precompile_to {
            Some(to) => Some((*addr, to)),
            None if ethereum_rules => Some((*addr, *addr)),
            None => None,
        })
        .collect()
}

impl<V: BlockReader> BlockReader for Fork<'_, V> {
    fn header(&self, hash: B256, number: u64) -> Option<HeaderView> {
        self.base.header(hash, number)
    }
    fn sign_txs(&self, hash: B256, number: u64) -> Option<Vec<SignTx>> {
        self.base.sign_txs(hash, number)
    }
}

impl<V: Env> Env for Fork<'_, V> {
    fn hash_of(&self, number: u64) -> Option<B256> {
        self.base.hash_of(number)
    }
    fn masternodes_at(&self, checkpoint: u64) -> Option<Vec<Address>> {
        self.base.masternodes_at(checkpoint)
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        self.base.wide_balances()
    }
    fn code(&self, hash: B256) -> Option<Bytes> {
        self.codes
            .get(&hash)
            .cloned()
            .or_else(|| self.base.code(hash))
    }
    fn standby_pool(&self, switch: u64) -> Option<Vec<Address>> {
        self.base.standby_pool(switch)
    }
    fn burn(&self, number: u64) -> Option<U256> {
        self.base.burn(number)
    }
}

/// One call of a simulated block, before nonce and gas are filled from state.
#[derive(Debug, Clone)]
pub struct SimCallIn {
    pub msg: crate::call::CallMsg,
    pub nonce: Option<u64>,
    /// Whether the request set `gas`; if not, the remaining block/RPC budget is used.
    pub gas_set: bool,
}

/// A simulated block: preliminary header (commitments still placeholders) and calls.
#[derive(Debug, Clone)]
pub struct SimFullBlock {
    pub header: Header,
    pub calls: Vec<SimCallIn>,
    pub overrides: Overrides,
}

/// Assembled result of one simulated block (`eth_simulateV1`).
#[derive(Debug, Clone)]
pub struct SimFullOut {
    pub header: Header,
    pub hash: B256,
    pub size: u64,
    pub txs: Vec<Bytes>,
    /// Sender of each item in `txs` (known for unsigned simulated transactions).
    pub senders: Vec<alloy_primitives::Address>,
    pub calls: Vec<SimCallOut>,
}

/// geth `types.EmptyWithdrawalsHash`.
pub const EMPTY_WITHDRAWALS_HASH: B256 =
    alloy_primitives::b256!("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");
/// geth `types.EmptyRequestsHash` (SHA-256 of the empty string).
pub const EMPTY_REQUESTS_HASH: B256 =
    alloy_primitives::b256!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
/// geth `types.EmptyUncleHash`.
pub const EMPTY_UNCLE_HASH: B256 =
    alloy_primitives::b256!("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");

/// RLP size of `[header, txs, uncles, withdrawals?]` (geth `types.Block.Size`).
pub fn block_rlp_size(header: &Header, txs: &[Bytes]) -> u64 {
    use alloy_rlp::Encodable;
    let mut tx_payload = Vec::new();
    for t in txs {
        // Legacy transactions are already an RLP list. Typed transactions are an
        // RLP string wrapping the type byte and payload (geth `Tx.EncodeRLP`).
        if t.first().is_some_and(|b| *b >= 0xc0) {
            tx_payload.extend_from_slice(t);
        } else {
            let raw: &[u8] = t.as_ref();
            raw.encode(&mut tx_payload);
        }
    }
    let mut txs_enc = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: tx_payload.len(),
    }
    .encode(&mut txs_enc);
    txs_enc.extend_from_slice(&tx_payload);

    let mut uncles = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: 0,
    }
    .encode(&mut uncles);

    let mut payload = Vec::new();
    header.encode(&mut payload);
    payload.extend_from_slice(&txs_enc);
    payload.extend_from_slice(&uncles);
    if header.withdrawals_hash.is_some() {
        alloy_rlp::Header {
            list: true,
            payload_length: 0,
        }
        .encode(&mut payload);
    }
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(&payload);
    u64::try_from(out.len()).unwrap_or(u64::MAX)
}

fn unsigned_tx(spec: &ChainSpec, m: &crate::call::CallMsg, nonce: u64, base_fee: bool) -> tx::Tx {
    let cap = |v: Option<U256>| u128::try_from(v.unwrap_or(U256::ZERO)).unwrap_or(u128::MAX);
    let blobs = !m.blob_hashes.is_empty();
    let set_code = !m.authorizations.is_empty();
    let dynamic = m.gas_price.is_none() && (base_fee || m.max_fee.is_some() || blobs || set_code);
    let ty = if set_code {
        4
    } else if blobs {
        3
    } else if dynamic {
        2
    } else if !spec.ethereum_rules && m.access_list.is_empty() {
        // XDC before Eip1559Block (its Berlin) refuses type 1: legacy, as XDC geth `ToTransaction`
        0
    } else {
        1
    };
    tx::Tx {
        ty,
        chain_id: Some(spec.chain_id),
        nonce,
        gas_price: (if dynamic {
            m.max_fee.or(m.gas_price)
        } else {
            m.gas_price
        })
        .unwrap_or(U256::ZERO),
        priority_fee: dynamic.then(|| m.max_priority_fee.unwrap_or(U256::ZERO)),
        gas: m.gas,
        to: m.to,
        value: m.value,
        data: m.data.clone(),
        access_list: m
            .access_list
            .iter()
            .map(|(address, keys)| tx::AccessItem {
                address: *address,
                keys: keys.clone(),
            })
            .collect(),
        from: m.from,
        blob_fee_cap: if blobs {
            Some(cap(m.blob_fee_cap).max(1))
        } else {
            None
        },
        blob_hashes: m.blob_hashes.clone(),
        authorizations: m.authorizations.clone(),
        frame: None,
    }
}

#[cfg(test)]
thread_local! {
    /// Transactions run by [`simulate_full`] on this thread (test hook).
    static SIM_TX_RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Run the body again for every call, as before the incremental simulate (the reference in tests).
    static SIM_NO_BATCH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn sim_no_batch() -> bool {
    SIM_NO_BATCH.with(|c| c.get())
}

#[cfg(not(test))]
fn sim_no_batch() -> bool {
    false
}

/// Run each block through the real block executor on a throw-away fork.
/// `gas_cap` is `--rpc.gascap` (the cross-block budget; 0 is unlimited).
#[allow(
    clippy::too_many_arguments,
    reason = "simulation needs independent block, environment, validation, and cancellation inputs"
)]
pub fn simulate_full<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    env: &E,
    parent: &Header,
    blocks: &[SimFullBlock],
    gas_cap: u64,
    validation: bool,
    cancel: &AtomicBool,
) -> Result<Vec<SimFullOut>, crate::ExecError> {
    use crate::execute_simulated;
    use crate::SimFlags;
    let flags = SimFlags {
        disable_nonce_check: !validation,
        disable_eip3607: true,
        disable_base_fee: !validation,
        disable_tx_gas_cap: !validation,
    };
    use std::sync::atomic::Ordering;
    use xone_consensus::verify::Body;

    let mut fork = Fork::new(view);
    let mut extra_codes = fork.codes.clone();
    let mut extra_hashes: BTreeMap<u64, B256> = BTreeMap::new();
    let mut parent_hdr = parent.clone();
    let mut budget = if gas_cap == 0 { u64::MAX } else { gas_cap };
    let mut out = Vec::with_capacity(blocks.len());
    let london = |n: u64| spec.london.is_active(n) || spec.is_eip1559(n);
    for b in blocks {
        if cancel.load(Ordering::Relaxed) {
            return Err(crate::ExecError::Unsupported("request cancelled"));
        }
        apply_overrides(&mut fork, &b.overrides, spec.ethereum_rules).map_err(|e| {
            crate::ExecError::Execution {
                index: 0,
                reason: e.to_string(),
            }
        })?;
        extra_codes.extend(fork.codes.clone());

        let mut used_in_block = 0u64;
        let mut txs = Vec::with_capacity(b.calls.len());
        for c in &b.calls {
            let nonce = c
                .nonce
                .unwrap_or_else(|| fork.account(c.msg.from).map_or(0, |a| a.nonce));
            let remaining_block = b.header.gas_limit.saturating_sub(used_in_block);
            let remaining = remaining_block.min(budget);
            let mut msg = c.msg.clone();
            if !c.gas_set || msg.gas > remaining {
                msg.gas = remaining;
            }
            let tx = unsigned_tx(
                spec,
                &msg,
                nonce,
                london(b.header.number) && b.header.base_fee.is_some(),
            );
            // Reserve the tx gas against the block (geth refunds unused after execution;
            // we only need the *limit* on the encoded tx here; used gas is deducted after).
            txs.push(tx);
            // Approximate reservation so the next default gas is capped by the budget.
            // Fine-tuned after execution using actual used gas.
            used_in_block = used_in_block.saturating_add(0); // filled below after exec
            let _ = remaining;
        }

        // Rebuild default gas after we know only previous *used* gas (not the full limit).
        // First pass above used remaining=budget for every call because used_in_block stayed 0.
        // Re-run filling with a running used of 0; actual used is only known after execution.
        // For the official two-call fixture, both omitted gas: first gets `gas_cap`, second
        // gets `gas_cap - used1` after the first receipt. We must execute sequentially to
        // set the second limit, so we build and... actually execute_simulated runs the
        // whole body at once. So we need either per-tx execution or a two-phase estimate.
        //
        // Geth sets the second gas after the first *executes*. The second tx's gas limit
        // is `budget - used1` (and block remaining). We cannot know used1 without running
        // the first tx. Work around: execute txs one at a time by calling execute_simulated
        // with a growing body, or run the first alone then the pair. Simplest: run each
        // prefix incrementally only to learn used gas of the last tx, then build the next
        // raw. That's O(n^2). n is small (Hive: 1-2 calls typically; cap 5000).
        // Better: build gas limits using a running budget updated by... we don't have used
        // yet. I'll execute one transaction at a time on the fork.
        let mut header_in = b.header.clone();
        header_in.parent_hash = parent_hdr.hash();
        crate::set_sim_blob_base_fee(
            b.overrides
                .block
                .blob_base_fee
                .map(|v| u128::try_from(v).unwrap_or(u128::MAX)),
        );
        let env2 = HashEnv {
            inner: env,
            extra_code: extra_codes.clone(),
            extra_hash: extra_hashes.clone(),
        };
        let mut raws = Vec::new();
        let mut senders = Vec::new();
        let mut last_outcome: Option<crate::BlockOutcome> = None;
        used_in_block = 0;
        let mut next_nonce: std::collections::BTreeMap<alloy_primitives::Address, u64> =
            std::collections::BTreeMap::new();
        // geth assigns auto-nonces before per-tx fee/balance checks. An omitted
        // nonce that would overflow is reported first (Hive overflow-nonce-validation)
        // so later calls are not masked by "max fee < base fee" on the first call.
        if validation {
            let mut nxt: std::collections::BTreeMap<alloy_primitives::Address, u64> =
                std::collections::BTreeMap::new();
            for c in &b.calls {
                let seen = nxt.contains_key(&c.msg.from);
                let expected = *nxt
                    .entry(c.msg.from)
                    .or_insert_with(|| fork.account(c.msg.from).map_or(0, |a| a.nonce));
                let remaining_block = header_in.gas_limit.saturating_sub(0);
                let remaining = remaining_block.min(budget);
                let supplied = if !c.gas_set { remaining } else { c.msg.gas };
                if c.nonce.is_none() && expected == u64::MAX && seen {
                    return Err(crate::ExecError::Execution {
                        index: 0,
                        reason: format!(
                            "nonce has max value: address {}, nonce: {expected} (supplied gas {supplied})",
                            c.msg.from.to_checksum(None),
                        ),
                    });
                }
                let nonce = c.nonce.unwrap_or(expected);
                nxt.insert(c.msg.from, nonce.saturating_add(1));
            }
        }
        // geth gives call k the gas left after calls 1..k-1 ran (`min(block gas left, RPC
        // budget left)` when gas is omitted or larger). The calls are added to the body with the
        // gas they asked for (`requested`), and the executor sets each limit as the block runs
        // (`execute_simulated_filled`), so the body runs once, not once per call. When a limit
        // differs from the placeholder in `raws`, the transaction is built again with it and the
        // body runs one more time without a fill, so hashes and roots are those of the final
        // transactions. `pending` counts the calls that have not run yet.
        let mut pending = 0usize;
        // the fill counts the receipt gas of every call in the body, so its cap is the budget at
        // the start of this block
        let block_budget = budget;
        let mut requested: Vec<Option<u64>> = Vec::new();
        let mut built: Vec<Option<tx::Tx>> = Vec::new();
        let mut deferred: Option<crate::ExecError> = None;
        let run = |raws: &[Bytes],
                   senders: &[alloy_primitives::Address],
                   fill: Option<&mut crate::SimGasFill>| {
            let body = Body {
                transactions: raws.to_vec(),
                uncles: vec![],
                withdrawals: header_in.withdrawals_hash.is_some().then(Vec::new),
            };
            crate::set_sim_precompile_moves(sim_precompile_moves(
                spec.ethereum_rules,
                &b.overrides,
            ));
            crate::set_sim_blob_base_fee(
                b.overrides
                    .block
                    .blob_base_fee
                    .map(|v| u128::try_from(v).unwrap_or(u128::MAX)),
            );
            #[cfg(test)]
            SIM_TX_RUNS.with(|c| c.set(c.get() + raws.len()));
            // parent view is the *block* parent, not mid-block: the body starts from the same
            // fork (pre-block) every time it runs.
            match fill {
                Some(fill) => crate::execute_simulated_filled(
                    spec,
                    &fork,
                    &header_in,
                    header_in.coinbase,
                    &body,
                    senders,
                    &parent_hdr,
                    &env2,
                    flags,
                    fill,
                ),
                None => execute_simulated(
                    spec,
                    &fork,
                    &header_in,
                    header_in.coinbase,
                    &body,
                    senders,
                    &parent_hdr,
                    &env2,
                    flags,
                ),
            }
        };
        // Charge the budget for the calls that ran in `outcome` and were not charged yet.
        let settle = |outcome: &crate::BlockOutcome,
                      pending: usize,
                      budget: &mut u64|
         -> Result<(), crate::ExecError> {
            let n = outcome.receipts.len();
            for (i, r) in outcome.receipts.iter().enumerate().skip(n - pending) {
                if r.gas_used > *budget {
                    return Err(crate::ExecError::Execution {
                        index: i,
                        reason: format!(
                            "RPC gas cap exhausted: need {}, remaining {}",
                            r.gas_used, *budget
                        ),
                    });
                }
                *budget -= r.gas_used;
            }
            Ok(())
        };
        // Run the pending calls with the fill, build the filled ones again with their limits, and
        // run once more without a fill when a limit changed.
        let flush = |raws: &mut Vec<Bytes>,
                     senders: &[alloy_primitives::Address],
                     requested: &mut Vec<Option<u64>>,
                     built: &mut Vec<Option<tx::Tx>>|
         -> Result<crate::BlockOutcome, crate::ExecError> {
            let mut fill = crate::SimGasFill {
                cap: block_budget,
                requested: requested.clone(),
                limits: Vec::new(),
            };
            let outcome = run(raws, senders, Some(&mut fill))?;
            let mut changed = false;
            for (i, req) in requested.iter_mut().enumerate() {
                if req.take().is_none() {
                    continue;
                }
                let (Some(t), Some(&gas)) = (built[i].as_mut(), fill.limits.get(i)) else {
                    continue;
                };
                if t.gas != gas {
                    t.gas = gas;
                    raws[i] = t.unsigned_raw();
                    changed = true;
                }
            }
            if changed {
                run(raws, senders, None)
            } else {
                Ok(outcome)
            }
        };
        for c in &b.calls {
            if cancel.load(Ordering::Relaxed) {
                return Err(crate::ExecError::Unsupported("request cancelled"));
            }
            let seen = next_nonce.contains_key(&c.msg.from);
            let expected = *next_nonce
                .entry(c.msg.from)
                .or_insert_with(|| fork.account(c.msg.from).map_or(0, |a| a.nonce));
            // The refusals below name the exact gas supplied, so the earlier calls run first;
            // a refusal ends the block, so this costs one run at most.
            let nonce_refused = match c.nonce {
                Some(n) => validation && n != expected,
                None => expected == u64::MAX && seen,
            };
            let fee_refused = validation
                && header_in.base_fee.is_some_and(|base| {
                    c.msg.max_fee.or(c.msg.gas_price).unwrap_or(U256::ZERO) < base
                });
            let exact = sim_no_batch() || nonce_refused || fee_refused;
            if exact && pending > 0 {
                let outcome = flush(&mut raws, &senders, &mut requested, &mut built)?;
                settle(&outcome, pending, &mut budget)?;
                used_in_block = outcome.gas_used;
                last_outcome = Some(outcome);
                pending = 0;
            }
            // Exact when nothing is pending; otherwise an upper bound that the fill lowers.
            let remaining_block = header_in.gas_limit.saturating_sub(used_in_block);
            let remaining = remaining_block.min(budget);
            let supplied = if !c.gas_set { remaining } else { c.msg.gas };
            let nonce = match c.nonce {
                Some(n) if validation && n != expected => {
                    let cmp = if n < expected { "low" } else { "high" };
                    deferred = Some(crate::ExecError::Execution {
                        index: raws.len(),
                        reason: format!(
                            "transaction validation error: nonce {n} too {cmp}, expected {expected}"
                        ),
                    });
                    break;
                }
                Some(n) => n,
                None if expected == u64::MAX && seen => {
                    deferred = Some(crate::ExecError::Execution {
                        index: raws.len(),
                        reason: format!(
                            "nonce has max value: address {}, nonce: {expected} (supplied gas {supplied})",
                            c.msg.from.to_checksum(None),
                        ),
                    });
                    break;
                }
                None => expected,
            };
            match nonce.checked_add(1) {
                Some(n) => {
                    next_nonce.insert(c.msg.from, n);
                }
                None => {
                    next_nonce.insert(c.msg.from, u64::MAX);
                }
            }
            let mut msg = c.msg.clone();
            if !c.gas_set {
                msg.gas = remaining;
            } else if msg.gas > remaining {
                if remaining == 0 {
                    deferred = Some(crate::ExecError::GasLimitReached { index: raws.len() });
                    break;
                }
                msg.gas = remaining;
            }
            // geth: after nonce, reject maxFee < baseFee (-38012) before balance (-38014).
            // Do not fill omitted fees when validation is on; that would skip this check.
            if validation {
                if let Some(base) = header_in.base_fee {
                    let fee_cap = msg.max_fee.or(msg.gas_price).unwrap_or(U256::ZERO);
                    if fee_cap < base {
                        deferred = Some(crate::ExecError::Execution {
                            index: raws.len(),
                            reason: format!(
                                "max fee per gas less than block base fee: address {}, maxFeePerGas: {fee_cap}, baseFee: {base} (supplied gas {supplied})",
                                msg.from.to_checksum(None),
                            ),
                        });
                        break;
                    }
                }
            }
            let tx = unsigned_tx(
                spec,
                &msg,
                nonce,
                london(header_in.number) && header_in.base_fee.is_some(),
            );
            raws.push(tx.unsigned_raw());
            senders.push(tx.from);
            // the per-call reference (tests) builds every limit here, as before the incremental simulate, without a fill
            requested.push((!sim_no_batch()).then_some(if c.gas_set {
                c.msg.gas
            } else {
                u64::MAX
            }));
            built.push(Some(tx));
            pending += 1;
        }
        // The calls before a refused one run first, as when each call ran on its own: their
        // execution error comes before the refusal.
        if pending > 0 {
            let outcome = flush(&mut raws, &senders, &mut requested, &mut built)?;
            settle(&outcome, pending, &mut budget)?;
            last_outcome = Some(outcome);
        }
        if let Some(e) = deferred {
            return Err(e);
        }
        let outcome = match last_outcome {
            Some(o) => o,
            None => {
                // empty block: still run the executor to compute roots and system calls
                let body = Body {
                    transactions: vec![],
                    uncles: vec![],
                    withdrawals: b.header.withdrawals_hash.is_some().then(Vec::new),
                };
                crate::set_sim_precompile_moves(sim_precompile_moves(
                    spec.ethereum_rules,
                    &b.overrides,
                ));
                crate::set_sim_blob_base_fee(
                    b.overrides
                        .block
                        .blob_base_fee
                        .map(|v| u128::try_from(v).unwrap_or(u128::MAX)),
                );
                execute_simulated(
                    spec,
                    &fork,
                    &header_in,
                    header_in.coinbase,
                    &body,
                    &[],
                    &parent_hdr,
                    &env2,
                    flags,
                )?
            }
        };
        let mut header = header_in.clone();
        header.state_root = outcome.state_root;
        header.tx_root = outcome.tx_root;
        header.receipt_root = outcome.receipt_root;
        header.bloom = outcome.bloom;
        header.gas_used = outcome.gas_used;
        if header.blob_gas_used.is_some() {
            let blobs: u64 = b
                .calls
                .iter()
                .map(|c| u64::try_from(c.msg.blob_hashes.len()).unwrap_or(u64::MAX))
                .sum();
            header.blob_gas_used = Some(blobs.saturating_mul(131_072));
        }
        if let Some(h) = outcome.bal_hash {
            header.block_access_list_hash = Some(h);
        }
        let hash = header.hash();
        let size = block_rlp_size(&header, &raws);
        extra_hashes.insert(header.number, hash);
        let mut calls = Vec::with_capacity(outcome.receipts.len());
        for (i, rec) in outcome.receipts.iter().enumerate() {
            let output = outcome
                .outputs
                .get(i)
                .cloned()
                .map_or_else(Bytes::new, std::convert::identity);
            let max = outcome
                .max_used
                .get(i)
                .copied()
                .unwrap_or(rec.gas_used)
                .max(rec.gas_used);
            calls.push(SimCallOut {
                result: crate::call::CallResult {
                    output: output.clone(),
                    gas_used: rec.gas_used,
                    max_used: max,
                    status: if rec.success {
                        crate::call::CallStatus::Success
                    } else if let Some(h) = outcome.halts.get(i).and_then(|h| h.clone()) {
                        crate::call::CallStatus::Halt(h)
                    } else {
                        crate::call::CallStatus::Revert
                    },
                    logs: rec.logs.clone(),
                },
            });
        }
        fork.apply(outcome.diff, outcome.codes);
        parent_hdr = header.clone();
        out.push(SimFullOut {
            header,
            hash,
            size,
            txs: raws,
            senders,
            calls,
        });
    }
    Ok(out)
}

/// Env that adds simulated block hashes (BLOCKHASH / EIP-2935) and deployed code.
struct HashEnv<'a, E> {
    inner: &'a E,
    extra_code: BTreeMap<B256, Bytes>,
    extra_hash: BTreeMap<u64, B256>,
}

impl<E: BlockReader> BlockReader for HashEnv<'_, E> {
    fn header(&self, hash: B256, number: u64) -> Option<HeaderView> {
        self.inner.header(hash, number)
    }
    fn sign_txs(&self, hash: B256, number: u64) -> Option<Vec<SignTx>> {
        self.inner.sign_txs(hash, number)
    }
}

impl<E: Env> Env for HashEnv<'_, E> {
    fn hash_of(&self, number: u64) -> Option<B256> {
        self.extra_hash
            .get(&number)
            .copied()
            .or_else(|| self.inner.hash_of(number))
    }
    fn masternodes_at(&self, checkpoint: u64) -> Option<Vec<Address>> {
        self.inner.masternodes_at(checkpoint)
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        self.inner.wide_balances()
    }
    fn code(&self, hash: B256) -> Option<Bytes> {
        self.extra_code
            .get(&hash)
            .cloned()
            .or_else(|| self.inner.code(hash))
    }
    fn standby_pool(&self, switch: u64) -> Option<Vec<Address>> {
        self.inner.standby_pool(switch)
    }
    fn burn(&self, number: u64) -> Option<U256> {
        self.inner.burn(number)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;
    use xone_primitives::Header;

    const ALICE: Address = address!("00000000000000000000000000000000000000a1");
    const BOB: Address = address!("00000000000000000000000000000000000000b2");

    #[derive(Default)]
    struct Mem {
        accounts: BTreeMap<Address, Account>,
        codes: BTreeMap<B256, Bytes>,
    }

    impl StateRead for Mem {
        fn account(&self, a: Address) -> Option<Account> {
            self.accounts.get(&a).cloned()
        }
        fn storage(&self, _: Address, _: B256) -> U256 {
            U256::ZERO
        }
        fn root_with(&self, _: &StateDiff) -> Result<B256, xone_state::Missing> {
            // No trie here: the tests compare block hashes built from the same placeholder.
            Ok(B256::ZERO)
        }
    }
    impl BlockReader for Mem {
        fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
            None
        }
        fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
            None
        }
    }
    impl Env for Mem {
        fn hash_of(&self, _: u64) -> Option<B256> {
            None
        }
        fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
            None
        }
        fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
            vec![]
        }
        fn code(&self, h: B256) -> Option<Bytes> {
            self.codes.get(&h).cloned()
        }
        fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
            None
        }
        fn burn(&self, _: u64) -> Option<U256> {
            None
        }
    }

    /// a JS tracer on simulated blocks: one outcome per call across blocks, the hooks reset
    /// between calls, and a later block sees an earlier block's writes.
    #[test]
    fn simulate_traced_live_runs_every_call_with_fresh_hooks() {
        #[derive(Default)]
        struct Count {
            resets: u32,
            done: u32,
        }
        impl LiveHooks for Count {
            fn finish(
                &mut self,
                o: &LiveTxOutcome,
                _: &mut dyn crate::live::LiveDb,
            ) -> Result<serde_json::Value, String> {
                self.done += 1;
                Ok(serde_json::json!({"n": self.done, "value": o.value.to::<u64>()}))
            }
            fn reset(&mut self) -> Result<(), String> {
                self.resets += 1;
                Ok(())
            }
        }
        let mut mem = Mem::default();
        mem.accounts.insert(
            ALICE,
            Account {
                balance: WideBalance::from(U256::from(1_000_000u64)),
                ..Account::default()
            },
        );
        let header = Header {
            number: 1_000,
            gas_limit: 50_000_000,
            timestamp: 1_600_000_000,
            ..Header::default()
        };
        let pay = |from, to, v: u64| CallMsg {
            from,
            to: Some(to),
            gas: 100_000,
            value: U256::from(v),
            ..CallMsg::default()
        };
        let block = |calls| SimBlock {
            header: header.clone(),
            overrides: Overrides::default(),
            calls,
        };
        let hook = Rc::new(RefCell::new(Count::default()));
        let out = simulate_traced_live(
            &xone_chainspec::apothem(),
            &mem,
            &mem,
            &[
                block(vec![pay(ALICE, BOB, 7)]),
                // BOB only has what the first block sent him
                block(vec![pay(BOB, ALICE, 5), pay(ALICE, BOB, 1)]),
            ],
            hook.clone(),
            0,
            None,
            &AtomicBool::new(false),
        )
        .expect("live simulate");
        let values: Vec<_> = out.iter().map(|o| o.result["value"].clone()).collect();
        assert_eq!(values, [7, 5, 1]);
        // re-armed after each finished call
        assert_eq!(hook.borrow().resets, 3);
        assert!(out.iter().all(|o| o.error.is_none()), "{:?}", out[1].error);
    }

    #[test]
    fn later_calls_see_earlier_writes_and_the_base_is_untouched() {
        let mut mem = Mem::default();
        mem.accounts.insert(
            ALICE,
            Account {
                balance: WideBalance::from(U256::from(1_000_000u64)),
                nonce: 0,
                ..Account::default()
            },
        );
        let spec = xone_chainspec::apothem();
        let header = Header {
            number: 1_000,
            gas_limit: 50_000_000,
            timestamp: 1_600_000_000,
            ..Header::default()
        };
        let send = CallMsg {
            from: ALICE,
            to: Some(BOB),
            gas: 100_000,
            value: U256::from(7u64),
            ..CallMsg::default()
        };
        let out = simulate(
            &spec,
            &mem,
            &mem,
            &[SimBlock {
                header: header.clone(),
                overrides: Overrides::default(),
                calls: vec![
                    send.clone(),
                    CallMsg {
                        from: BOB,
                        to: Some(ALICE),
                        gas: 100_000,
                        value: U256::from(3u64),
                        ..CallMsg::default()
                    },
                ],
            }],
            &AtomicBool::new(false),
        )
        .expect("simulate");
        assert_eq!(out[0].calls.len(), 2);
        assert!(
            !out[0].calls[0].result.failed(),
            "{:?}",
            out[0].calls[0].result
        );
        assert!(
            !out[0].calls[1].result.failed(),
            "{:?}",
            out[0].calls[1].result
        );
        // the base view is unchanged
        assert_eq!(mem.account(BOB), None);
        assert_eq!(
            mem.account(ALICE).unwrap().balance,
            WideBalance::from(U256::from(1_000_000u64))
        );
    }

    /// `n` value transfers from ALICE in one simulated block, `gas` set on each when `Some`.
    fn sim_transfers(n: u8, gas: Option<u64>, no_batch: bool) -> (Vec<SimFullOut>, usize) {
        let mut mem = Mem::default();
        mem.accounts.insert(
            ALICE,
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(18))),
                ..Account::default()
            },
        );
        // Ethereum mainnet after London, before the merge: the calls are type 2.
        let spec = xone_chainspec::EthereumNetwork::Mainnet
            .spec()
            .expect("mainnet spec");
        let parent = Header {
            number: 12_999_999,
            gas_limit: 30_000_000,
            timestamp: 1_628_000_000,
            difficulty: U256::from(1u64 << 40),
            base_fee: Some(U256::from(1u64)),
            ..Header::default()
        };
        let header = Header {
            number: 13_000_000,
            gas_limit: 30_000_000,
            timestamp: 1_628_000_013,
            difficulty: U256::from(1u64 << 40),
            base_fee: Some(U256::from(1u64)),
            ..Header::default()
        };
        let calls = (0..n)
            .map(|i| SimCallIn {
                msg: CallMsg {
                    from: ALICE,
                    to: Some(Address::with_last_byte(0xb0 + i)),
                    gas: gas.unwrap_or(0),
                    value: U256::from(7u64 + u64::from(i)),
                    ..CallMsg::default()
                },
                nonce: None,
                gas_set: gas.is_some(),
            })
            .collect();
        SIM_NO_BATCH.with(|c| c.set(no_batch));
        SIM_TX_RUNS.with(|c| c.set(0));
        let out = simulate_full(
            &spec,
            &mem,
            &mem,
            &parent,
            &[SimFullBlock {
                header,
                calls,
                overrides: Overrides::default(),
            }],
            30_000_000,
            false,
            &AtomicBool::new(false),
        )
        .expect("simulate_full");
        SIM_NO_BATCH.with(|c| c.set(false));
        (out, SIM_TX_RUNS.with(|c| c.get()))
    }

    /// a block of calls to contracts whose output is the GAS left (`0xc0`), or that store it
    /// and then return it (`0xc1`), so every result depends on the exact limit each call ran with.
    /// `gases[i]` is the gas of call `i` (`None` = omitted). Returns the result and the runs.
    fn sim_gas_probe(
        gases: &[Option<u64>],
        gas_cap: u64,
        block_gas: u64,
        no_batch: bool,
    ) -> (Result<Vec<SimFullOut>, crate::ExecError>, usize) {
        let mut mem = Mem::default();
        mem.accounts.insert(
            ALICE,
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(18))),
                ..Account::default()
            },
        );
        // GAS PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
        let probe = Bytes::from_static(&[0x5a, 0x60, 0, 0x52, 0x60, 0x20, 0x60, 0, 0xf3]);
        // GAS PUSH1 0 SSTORE, then the probe
        let store = Bytes::from_static(&[
            0x5a, 0x60, 0, 0x55, 0x5a, 0x60, 0, 0x52, 0x60, 0x20, 0x60, 0, 0xf3,
        ]);
        for (a, code) in [(0xc0u8, probe), (0xc1, store)] {
            let h = alloy_primitives::keccak256(&code);
            mem.codes.insert(h, code);
            mem.accounts.insert(
                Address::with_last_byte(a),
                Account {
                    code_hash: h,
                    ..Account::default()
                },
            );
        }
        let spec = xone_chainspec::EthereumNetwork::Mainnet
            .spec()
            .expect("mainnet spec");
        let at = |number: u64, timestamp: u64| Header {
            number,
            gas_limit: block_gas,
            timestamp,
            difficulty: U256::from(1u64 << 40),
            base_fee: Some(U256::from(1u64)),
            ..Header::default()
        };
        let calls = gases
            .iter()
            .zip(0u8..)
            .map(|(g, i)| SimCallIn {
                msg: CallMsg {
                    from: ALICE,
                    to: Some(Address::with_last_byte(0xc0 + i % 2)),
                    gas: g.unwrap_or(0),
                    ..CallMsg::default()
                },
                nonce: None,
                gas_set: g.is_some(),
            })
            .collect();
        SIM_NO_BATCH.with(|c| c.set(no_batch));
        SIM_TX_RUNS.with(|c| c.set(0));
        let out = simulate_full(
            &spec,
            &mem,
            &mem,
            &at(12_999_999, 1_628_000_000),
            &[SimFullBlock {
                header: at(13_000_000, 1_628_000_013),
                calls,
                overrides: Overrides::default(),
            }],
            gas_cap,
            false,
            &AtomicBool::new(false),
        );
        SIM_NO_BATCH.with(|c| c.set(false));
        (out, SIM_TX_RUNS.with(|c| c.get()))
    }

    /// the batched run with the executor's gas fill gives the result of the per-call
    /// reference (each call run on the body before it), bit for bit, for omitted, set and clipped
    /// gas, an RPC cap and a block gas limit that run out, in at most two runs of the body.
    #[test]
    fn simulate_full_gas_fill_matches_the_per_call_reference() {
        let none = None;
        let cases: Vec<(Vec<Option<u64>>, u64, u64)> = vec![
            (vec![none], 30_000_000, 30_000_000),
            (vec![none; 2], 30_000_000, 30_000_000),
            (vec![none; 8], 30_000_000, 30_000_000),
            (
                vec![none, Some(60_000), none, Some(25_000_000), none],
                0,
                30_000_000,
            ),
            // the RPC cap clips the later calls, then runs out
            (
                vec![none, Some(50_000), none, none, Some(90_000)],
                200_000,
                30_000_000,
            ),
            (
                vec![Some(80_000), Some(80_000), Some(80_000)],
                150_000,
                30_000_000,
            ),
            // the block gas limit clips the later calls, then runs out
            (vec![none, none, Some(40_000), none], 0, 100_000),
            (vec![Some(60_000), Some(60_000)], 0, 100_000),
        ];
        for (gases, cap, block_gas) in cases {
            let (batched, runs) = sim_gas_probe(&gases, cap, block_gas, false);
            let (reference, _) = sim_gas_probe(&gases, cap, block_gas, true);
            match (&batched, &reference) {
                (Ok(a), Ok(b)) => same_out(a, b),
                (a, b) => assert_eq!(
                    format!("{:?}", a.as_ref().err()),
                    format!("{:?}", b.as_ref().err()),
                    "{gases:?} cap {cap} block {block_gas}"
                ),
            }
            let n = gases.len();
            assert!(runs <= 2 * n, "{gases:?}: {runs} runs for {n} calls");
        }
    }

    /// omitted gas no longer runs the growing body once per call.
    #[test]
    fn simulate_full_without_gas_runs_the_body_at_most_twice() {
        for m in [1u8, 2, 5, 20] {
            let (_, runs) = sim_transfers(m, None, false);
            let (_, ref_runs) = sim_transfers(m, None, true);
            let n = usize::from(m);
            assert!(runs <= 2 * n, "{runs} runs for {n} calls");
            assert_eq!(ref_runs, n * (n + 1) / 2);
        }
    }

    fn same_out(a: &[SimFullOut], b: &[SimFullOut]) {
        assert_eq!(a.len(), b.len());
        for (x, y) in a.iter().zip(b) {
            assert_eq!(x.hash, y.hash);
            assert_eq!(x.header, y.header);
            assert_eq!(x.txs, y.txs);
            assert_eq!(x.calls.len(), y.calls.len());
            for (c, d) in x.calls.iter().zip(&y.calls) {
                assert_eq!(format!("{:?}", c.result), format!("{:?}", d.result));
            }
        }
    }

    /// One call to IDENTITY (0x04) with input `0x1234`, its code overridden without a move.
    fn sim_identity_with_code(spec: &ChainSpec) -> CallResult {
        let mut mem = Mem::default();
        mem.accounts.insert(
            ALICE,
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(18))),
                ..Account::default()
            },
        );
        let identity = Address::with_last_byte(4);
        let parent = Header {
            number: 12_999_999,
            gas_limit: 30_000_000,
            timestamp: 1_628_000_000,
            difficulty: U256::from(1u64 << 40),
            base_fee: Some(U256::from(1u64)),
            ..Header::default()
        };
        let header = Header {
            number: 13_000_000,
            gas_limit: 30_000_000,
            timestamp: 1_628_000_013,
            difficulty: U256::from(1u64 << 40),
            base_fee: Some(U256::from(1u64)),
            ..Header::default()
        };
        let mut overrides = Overrides::default();
        overrides.accounts.insert(
            identity,
            crate::call::AccountOverride {
                // PUSH1 42 PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
                code: Some(Bytes::from_static(&[
                    0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
                ])),
                ..Default::default()
            },
        );
        let calls = vec![SimCallIn {
            msg: CallMsg {
                from: ALICE,
                to: Some(identity),
                data: Bytes::from_static(&[0x12, 0x34]),
                ..CallMsg::default()
            },
            nonce: None,
            gas_set: false,
        }];
        let out = simulate_full(
            spec,
            &mem,
            &mem,
            &parent,
            &[SimFullBlock {
                header,
                calls,
                overrides,
            }],
            30_000_000,
            false,
            &AtomicBool::new(false),
        )
        .expect("simulate_full");
        out[0].calls[0].result.clone()
    }

    #[test]
    fn override_precompile_code_without_move_runs_the_code() {
        // execution-apis `ethSimulate-override-precompile-code-without-move`.
        let spec = xone_chainspec::EthereumNetwork::Mainnet
            .spec()
            .expect("mainnet spec");
        let r = sim_identity_with_code(&spec);
        assert!(!r.failed(), "{r:?}");
        let mut want = [0u8; 32];
        want[31] = 0x2a;
        assert_eq!(r.output.as_ref(), &want[..], "the override code runs");
    }

    #[test]
    fn xdc_rules_keep_the_precompile_under_a_code_override() {
        let mut o = Overrides::default();
        o.accounts
            .insert(Address::with_last_byte(4), Default::default());
        assert!(sim_precompile_moves(false, &o).is_empty());
        let a = Address::with_last_byte(4);
        assert_eq!(sim_precompile_moves(true, &o), vec![(a, a)]);
    }

    #[test]
    fn simulate_full_runs_each_call_with_gas_once() {
        for n in [1u8, 2, 5] {
            let (batched, runs) = sim_transfers(n, Some(30_000), false);
            let (reference, ref_runs) = sim_transfers(n, Some(30_000), true);
            same_out(&batched, &reference);
            let n = usize::from(n);
            assert_eq!(runs, n, "each call runs once");
            assert_eq!(ref_runs, n * (n + 1) / 2);
        }
    }

    #[test]
    fn simulate_full_without_gas_still_matches() {
        // An omitted gas needs the gas the earlier calls used (geth), so the result must not change.
        let (batched, _) = sim_transfers(3, None, false);
        let (reference, _) = sim_transfers(3, None, true);
        same_out(&batched, &reference);
    }

    #[test]
    fn hive_simple_simulate_first_tx_hash_matches_official_fixture() {
        // Official Hive rpc-compat `ethSimulate-simple.io`, first call, gas cap 50_000_000.
        let to = address!("c100000000000000000000000000000000000000");
        let tx = tx::Tx {
            ty: 2,
            chain_id: Some(3_503_995_874_084_926),
            nonce: 0,
            gas_price: U256::from(0),
            priority_fee: Some(U256::from(0)),
            gas: 50_000_000,
            to: Some(to),
            value: U256::from(1000u64),
            data: Bytes::new(),
            access_list: vec![],
            from: address!("c000000000000000000000000000000000000000"),
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            frame: None,
        };
        assert_eq!(
            tx.unsigned_hash(),
            alloy_primitives::b256!(
                "f1c5abb08809ef760f87aeabe7a87284c60797192dab6d2f0d26c27c9c038e9d"
            )
        );
        let second = tx::Tx {
            ty: 2,
            chain_id: Some(3_503_995_874_084_926),
            nonce: 0,
            gas_price: U256::from(0),
            priority_fee: Some(U256::from(0)),
            gas: 50_000_000 - 0x31f38,
            to: Some(address!("c200000000000000000000000000000000000000")),
            value: U256::from(1000u64),
            data: Bytes::new(),
            access_list: vec![],
            from: address!("c100000000000000000000000000000000000000"),
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            frame: None,
        };
        assert_eq!(
            second.unsigned_hash(),
            alloy_primitives::b256!(
                "d11045d2bb31034b28488cf157866971e3104cfe44dd2b5f7cbbadead4892e0f"
            )
        );
    }
    fn signer_key() -> k256::ecdsa::SigningKey {
        k256::ecdsa::SigningKey::from_slice(&[7u8; 32]).expect("nonzero key")
    }

    fn signer_address() -> Address {
        let p = signer_key().verifying_key().to_encoded_point(false);
        Address::from_slice(&alloy_primitives::keccak256(&p.as_bytes()[1..])[12..])
    }

    fn sign_hash(hash: B256) -> (u8, U256, U256) {
        let (sig, id) = signer_key()
            .sign_prehash_recoverable(hash.as_slice())
            .expect("sign");
        let b = sig.to_bytes();
        (
            id.to_byte(),
            U256::from_be_slice(&b[..32]),
            U256::from_be_slice(&b[32..]),
        )
    }

    /// EIP-155 legacy transfer signed by [`signer_address`].
    fn signed_legacy_transfer(
        spec: &ChainSpec,
        nonce: u64,
        gas: u64,
        to: Address,
        value: U256,
    ) -> Bytes {
        use alloy_primitives::TxKind;
        use alloy_rlp::RlpEncodable;

        #[derive(RlpEncodable)]
        struct Unsigned {
            nonce: u64,
            gas_price: u128,
            gas: u64,
            to: TxKind,
            value: U256,
            data: Bytes,
            chain: u64,
            r: u8,
            s: u8,
        }
        #[derive(RlpEncodable)]
        struct Eip155 {
            nonce: u64,
            gas_price: u128,
            gas: u64,
            to: TxKind,
            value: U256,
            data: Bytes,
            v: U256,
            r: U256,
            s: U256,
        }
        let to = TxKind::Call(to);
        let chain = spec.chain_id;
        let gas_price = 1u128;
        let h = alloy_primitives::keccak256(alloy_rlp::encode(&Unsigned {
            nonce,
            gas_price,
            gas,
            to,
            value,
            data: Bytes::new(),
            chain,
            r: 0,
            s: 0,
        }));
        let (y, r, s) = sign_hash(h);
        alloy_rlp::encode(&Eip155 {
            nonce,
            gas_price,
            gas,
            to,
            value,
            data: Bytes::new(),
            v: U256::from(35 + 2 * chain + u64::from(y)),
            r,
            s,
        })
        .into()
    }

    #[test]
    fn a_bundle_run_stops_before_a_transaction_whose_gas_limit_exceeds_the_gas_left() {
        let spec = xone_chainspec::apothem();
        let from = signer_address();
        let mut mem = Mem::default();
        mem.accounts.insert(
            from,
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(18))),
                ..Account::default()
            },
        );
        let parent = Header {
            number: 999,
            gas_limit: 50_000,
            timestamp: 1_600_000_000,
            ..Header::default()
        };
        let header = Header {
            number: 1_000,
            gas_limit: 50_000,
            timestamp: 1_600_000_002,
            ..Header::default()
        };
        // Each transfer uses 21 000 gas but asks for 30 000: after the first, 29 000 is left,
        // so the second does not fit even though it would use less than that.
        let raws: Vec<Bytes> = (0..3)
            .map(|nonce| signed_legacy_transfer(&spec, nonce, 30_000, BOB, U256::from(1u64)))
            .collect();
        let run = balances_after_each(
            &spec,
            &mem,
            &parent,
            &header,
            &mem,
            &raws,
            None,
            header.gas_limit,
            &AtomicBool::new(false),
        )
        .expect("bundle run");
        assert!(
            !run.txs.is_empty() && !run.txs[0].0.failed(),
            "the first transfer should run: {:?}",
            run.txs.first().map(|(r, _)| r)
        );
        assert_eq!(
            run.txs.len(),
            1,
            "a transaction whose gas limit exceeds the gas left must not run (gas used: {:?})",
            run.txs.iter().map(|(r, _)| r.gas_used).collect::<Vec<_>>()
        );
        assert_eq!(run.txs[0].0.gas_used, 21_000);
    }

    #[test]
    fn a_bundle_run_stops_when_the_gas_limit_is_exactly_consumed() {
        let spec = xone_chainspec::apothem();
        let from = signer_address();
        let mut mem = Mem::default();
        mem.accounts.insert(
            from,
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(18))),
                ..Account::default()
            },
        );
        let parent = Header {
            number: 999,
            gas_limit: 21_000,
            timestamp: 1_600_000_000,
            ..Header::default()
        };
        let header = Header {
            number: 1_000,
            gas_limit: 21_000,
            timestamp: 1_600_000_002,
            ..Header::default()
        };
        let raws: Vec<Bytes> = (0..3)
            .map(|nonce| signed_legacy_transfer(&spec, nonce, 21_000, BOB, U256::from(1u64)))
            .collect();
        let run = balances_after_each(
            &spec,
            &mem,
            &parent,
            &header,
            &mem,
            &raws,
            None,
            header.gas_limit,
            &AtomicBool::new(false),
        )
        .expect("bundle run");
        assert!(
            !run.txs.is_empty() && !run.txs[0].0.failed(),
            "the first transfer should run: {:?}",
            run.txs.first().map(|(r, _)| r)
        );
        assert_eq!(
            run.txs.len(),
            1,
            "once the limit is exactly consumed, later transactions must not run (gas used: {:?})",
            run.txs.iter().map(|(r, _)| r.gas_used).collect::<Vec<_>>()
        );
        assert_eq!(run.txs[0].0.gas_used, 21_000);
    }

    #[test]
    fn a_bundle_that_exactly_fills_the_gas_limit_runs_every_transaction() {
        let spec = xone_chainspec::apothem();
        let mut mem = Mem::default();
        mem.accounts.insert(
            signer_address(),
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(18))),
                ..Account::default()
            },
        );
        let parent = Header {
            number: 999,
            gas_limit: 42_000,
            timestamp: 1_600_000_000,
            ..Header::default()
        };
        let header = Header {
            number: 1_000,
            gas_limit: 42_000,
            timestamp: 1_600_000_002,
            ..Header::default()
        };
        let raws: Vec<Bytes> = (0..2)
            .map(|nonce| signed_legacy_transfer(&spec, nonce, 21_000, BOB, U256::from(1u64)))
            .collect();
        let run = balances_after_each(
            &spec,
            &mem,
            &parent,
            &header,
            &mem,
            &raws,
            None,
            header.gas_limit,
            &AtomicBool::new(false),
        )
        .expect("bundle run");
        assert_eq!(run.txs.len(), raws.len());
        assert!(run
            .txs
            .iter()
            .all(|(r, _)| !r.failed() && r.gas_used == 21_000));
    }

    #[test]
    fn a_gas_pool_below_the_header_limit_keeps_gaslimit_at_the_header_value() {
        let spec = xone_chainspec::apothem();
        let mut mem = Mem::default();
        mem.accounts.insert(
            signer_address(),
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(18))),
                ..Account::default()
            },
        );
        // GASLIMIT PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
        let probe_code = Bytes::from_static(&[0x45, 0x60, 0, 0x52, 0x60, 0x20, 0x60, 0, 0xf3]);
        let code_hash = alloy_primitives::keccak256(&probe_code);
        mem.codes.insert(code_hash, probe_code);
        let probe = Address::with_last_byte(0xc0);
        mem.accounts.insert(
            probe,
            Account {
                code_hash,
                ..Account::default()
            },
        );
        let parent = Header {
            number: 999,
            gas_limit: 100_000,
            timestamp: 1_600_000_000,
            ..Header::default()
        };
        let header = Header {
            number: 1_000,
            gas_limit: 100_000,
            timestamp: 1_600_000_002,
            ..Header::default()
        };
        let raws: Vec<Bytes> = (0..2)
            .map(|nonce| signed_legacy_transfer(&spec, nonce, 30_000, probe, U256::ZERO))
            .collect();
        // The pool is smaller than the header gas limit, as when a node caps simulation gas.
        let run = balances_after_each(
            &spec,
            &mem,
            &parent,
            &header,
            &mem,
            &raws,
            None,
            30_000,
            &AtomicBool::new(false),
        )
        .expect("bundle run");
        assert_eq!(
            run.txs.len(),
            1,
            "the pool still bounds the bundle: the second transaction does not fit"
        );
        let (first, _) = &run.txs[0];
        assert!(!first.failed(), "the probe call should succeed: {first:?}");
        assert_eq!(
            U256::from_be_slice(&first.output),
            U256::from(header.gas_limit),
            "GASLIMIT must read the header gas limit, not the pool"
        );
    }
}

/// One step of [`trace_sequence`]: a call object or a signed transaction.
#[derive(Debug, Clone)]
pub enum SeqItem {
    Call(Box<CallMsg>),
    RawTx(Bytes),
}

#[derive(Debug, Clone)]
pub struct SeqOut {
    pub result: CallResult,
    pub trace: TxTrace,
    pub signed: bool,
}

fn tx_to_msg(t: &Tx) -> CallMsg {
    CallMsg {
        from: t.from,
        to: t.to,
        gas: t.gas,
        gas_price: Some(t.gas_price),
        max_fee: (t.ty == 2).then_some(t.gas_price),
        max_priority_fee: t.priority_fee,
        value: t.value,
        data: t.data.clone(),
        overrides: Overrides::default(),
        access_list: t
            .access_list
            .iter()
            .map(|i| (i.address, i.keys.clone()))
            .collect(),
        blob_fee_cap: t.blob_fee_cap.map(U256::from),
        blob_hashes: t.blob_hashes.clone(),
        authorizations: t.authorizations.clone(),
    }
}

/// Sequential calls and signed transactions on a throw-away overlay of `view`.
/// Writes stay on the overlay; the base view and the canonical chain are not written.
/// Each item's output goes to `on_item` as soon as it is traced, so the caller can stop the run
/// (return `false`) once its response budget is spent instead of holding every trace.
#[allow(
    clippy::too_many_arguments,
    reason = "a sequence run needs independent view, environment, item sink and cancellation inputs"
)]
pub fn trace_sequence<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    items: &[SeqItem],
    kind: TraceKind,
    cancel: &AtomicBool,
    on_item: &mut dyn FnMut(SeqOut) -> bool,
) -> Result<(), CallError> {
    let mut fork = Fork::new(view);
    for item in items {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(CallError::Aborted);
        }
        let (msg, signed) = match item {
            SeqItem::Call(m) => ((**m).clone(), false),
            SeqItem::RawTx(raw) => {
                let t = tx::decode(raw, spec.chain_id)
                    .map_err(|e| CallError::Invalid(e.to_string()))?;
                (tx_to_msg(&t), true)
            }
        };
        let env2 = CodeEnv {
            inner: env,
            extra: fork.codes.clone(),
        };
        let (result, trace, diff, codes) =
            call_traced_with_state(spec, &fork, header, &env2, &msg, kind, cancel)?;
        fork.apply(diff, codes);
        if !on_item(SeqOut {
            result,
            trace,
            signed,
        }) {
            break;
        }
    }
    Ok(())
}

/// Like [`trace_sequence`], but each item is observed by live step hooks (JavaScript tracers).
/// The hook is reset between items so each one starts with a fresh tracer object. Each outcome
/// goes to `on_item` as it is produced; `false` stops the run.
#[allow(
    clippy::too_many_arguments,
    reason = "live tracing needs independent view, environment, hook, budget, deadline and cancellation inputs"
)]
pub fn trace_sequence_live<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    items: &[SeqItem],
    hook: Rc<RefCell<dyn LiveHooks>>,
    budget: u64,
    deadline: Option<Instant>,
    cancel: &AtomicBool,
    on_item: &mut dyn FnMut(LiveTxOutcome) -> bool,
) -> Result<(), CallError> {
    let mut fork = Fork::new(view);
    for (i, item) in items.iter().enumerate() {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(CallError::Aborted);
        }
        if i > 0 {
            hook.borrow_mut().reset().map_err(CallError::Invalid)?;
        }
        let msg = match item {
            SeqItem::Call(m) => (**m).clone(),
            SeqItem::RawTx(raw) => {
                let t = tx::decode(raw, spec.chain_id)
                    .map_err(|e| CallError::Invalid(e.to_string()))?;
                tx_to_msg(&t)
            }
        };
        let env2 = CodeEnv {
            inner: env,
            extra: fork.codes.clone(),
        };
        let (_result, outcome, diff, codes) = call_traced_live_with_state(
            spec,
            &fork,
            header,
            &env2,
            &msg,
            hook.clone(),
            budget,
            deadline,
            cancel,
        )?;
        fork.apply(diff, codes);
        if !on_item(outcome) {
            break;
        }
    }
    Ok(())
}

/// The fee recipient `mev_simBundle` measures, with its balance before the first transaction and
/// after each one.
#[derive(Debug, Clone)]
pub struct BundleRun {
    pub recipient: Address,
    pub start: U256,
    pub txs: Vec<(CallResult, U256)>,
}

/// Signed transactions applied in order on a throw-away overlay of `view` under `header`
/// (`mev_simBundle`). A failed transaction's state is kept, as in a block. The measured
/// account is the one the fee is credited to: the author (`coinbase` when given, else the sealer of
/// `parent`, the block `view` is the state after), or the owner of its masternode once TIPTRC21Fee is active.
/// `gas_pool` bounds the gas the bundle may use in total. It is separate from `header.gas_limit`,
/// which is what the GASLIMIT opcode reads.
#[allow(
    clippy::too_many_arguments,
    reason = "a bundle run needs independent view, header, environment, coinbase and cancellation inputs"
)]
pub fn balances_after_each<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    parent: &Header,
    header: &Header,
    env: &E,
    raws: &[Bytes],
    coinbase: Option<Address>,
    gas_pool: u64,
    cancel: &AtomicBool,
) -> Result<BundleRun, CallError> {
    // the next block's sealer is not known; the parent's stands in for it
    let author = coinbase
        .unwrap_or_else(|| xone_evm::fees::block_author(spec, parent).unwrap_or(parent.coinbase));
    let rules = xone_evm::spec::rules_at(spec, header.number, header.timestamp, header.difficulty)
        .map_err(|e| CallError::Invalid(e.to_string()))?;
    // ponytail: the measured recipient is the owner before the bundle. Each transaction's fee
    // goes to the owner of the state it runs on (`run_msg` reads it per call), so with
    // `coinbaseOwnerPerTxBlock` (Apothem from 83,600,000) a bundle that changes the owner
    // is measured on the old one; known limit of the RPC, block execution is per transaction.
    let who = if rules.fee_to_owner {
        xone_state::system_contracts::validator_0x88::candidate_owner(view, author)
            .unwrap_or(author)
    } else {
        author
    };
    let bal = |f: &Fork<'_, V>| {
        f.account(who)
            .and_then(|a| a.balance.to_u256())
            .unwrap_or(U256::ZERO)
    };
    let mut fork = Fork::new(view);
    let start = bal(&fork);
    let mut remaining = gas_pool;
    let mut out = Vec::with_capacity(raws.len());
    for raw in raws {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(CallError::Aborted);
        }
        let t = tx::decode(raw, spec.chain_id).map_err(|e| CallError::Invalid(e.to_string()))?;
        let env2 = CodeEnv {
            inner: env,
            extra: fork.codes.clone(),
        };
        let mut msg = tx_to_msg(&t);
        // A block's gas pool admits a transaction only when its gas limit fits in the gas
        // left. Stop before a transaction that does not fit, so it never runs; the caller
        // reports the limit error when the returned list is shorter than the bundle.
        if msg.gas > remaining {
            break;
        }
        msg.overrides.block.coinbase = Some(author);
        let (result, diff, codes) = call_with_state(spec, &fork, header, &env2, &msg, cancel)?;
        fork.apply(diff, codes);
        remaining = remaining.saturating_sub(result.gas_used);
        out.push((result, bal(&fork)));
    }
    Ok(BundleRun {
        recipient: who,
        start,
        txs: out,
    })
}

/// Account as it stands after applying `items` on a throw-away overlay of `view` (helper).
pub fn account_after_sequence<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    items: &[SeqItem],
    who: Address,
    cancel: &AtomicBool,
) -> Result<Option<xone_state::Account>, CallError> {
    let mut fork = Fork::new(view);
    for item in items {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(CallError::Aborted);
        }
        let msg = match item {
            SeqItem::Call(m) => (**m).clone(),
            SeqItem::RawTx(raw) => {
                let t = tx::decode(raw, spec.chain_id)
                    .map_err(|e| CallError::Invalid(e.to_string()))?;
                tx_to_msg(&t)
            }
        };
        let env2 = CodeEnv {
            inner: env,
            extra: fork.codes.clone(),
        };
        let (_result, diff, codes) = call_with_state(spec, &fork, header, &env2, &msg, cancel)?;
        fork.apply(diff, codes);
    }
    Ok(fork.account(who))
}
