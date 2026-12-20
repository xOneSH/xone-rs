//! Opt-in deterministic parallel transaction execution with serial fallback.
//!
//! Serial `run_block` stays the default and the correctness oracle. When
//! [`enabled`] is set, a block of plain EVM transactions may be speculated
//! against the immutable parent view, validated in block order, re-executed
//! on read/write or write/write conflicts, and applied as committed diffs. A value transfer whose
//! only conflict is its codeless recipient is rebased on the committed balance instead.
//! Special transactions, TRC21 fees and traces are not proven independent and
//! fall back to the serial loop. An Amsterdam block runs here only with its
//! verified access list ([`try_run_bal`]); without one it runs serially. Workers never
//! compute a state root or publish a head. A worker panic, a retry budget
//! exhaustion, or an ineligible block also falls back. No throughput or
//! resource measurement is claimed here.

use super::{check_denylist, evm_error, tx_env, Env, ExecError, Overlay, Tx};
use crate::bal::Bal;
use alloy_primitives::{Address, Bytes, B256, U256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;
use xone_chainspec::ChainSpec;
use xone_consensus::chain::{BlockReader, HeaderView, SignTx};
use xone_evm::engine::BlockEvm;
use xone_evm::{
    handler::build_evm_inspected,
    route::{route, Route},
    spec::{XdcBlock, XdcRules},
    special::Receipt,
};
use xone_primitives::Header;
use xone_primitives::WideBalance;
use xone_state::{Account, OverlayRead, StateDiff, StateRead};

/// Retry budget for conflict re-execution. Exhaustion falls back to serial.
const RETRY_BUDGET: usize = 4;
/// Bound on speculative worker threads.
const WORKERS_MAX: usize = 8;

static ENABLED: AtomicBool = AtomicBool::new(false);

/// Turns the opt-in parallel path on or off. Default is off.
pub fn set_enabled(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
}

/// Whether `--exec.parallel` (or [`set_enabled`]) is on.
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

struct SpecTx {
    /// Each account read from the parent view, with the value read.
    reads_accounts: BTreeMap<Address, Option<Account>>,
    reads_slots: BTreeSet<(Address, B256)>,
    writes_accounts: BTreeSet<Address>,
    writes_slots: BTreeSet<(Address, B256)>,
    wiped: BTreeSet<Address>,
    diff: StateDiff,
    codes: BTreeMap<B256, Bytes>,
    gas: u64,
    success: bool,
    logs: Vec<alloy_primitives::Log>,
    /// Return data, halt text and gas spent before refunds, as the serial loop records them.
    output: Bytes,
    halt: Option<String>,
    max_used: u64,
    /// The fee credit held back from the block author, applied in block order.
    fee: Option<(Address, U256)>,
    /// Wall time of the speculation (`--debug.logslowblock.tx`).
    took: std::time::Duration,
}

#[derive(Clone)]
struct WriteSet {
    accounts: BTreeSet<Address>,
    slots: BTreeSet<(Address, B256)>,
    wiped: BTreeSet<Address>,
}

impl WriteSet {
    fn new() -> Self {
        Self {
            accounts: BTreeSet::new(),
            slots: BTreeSet::new(),
            wiped: BTreeSet::new(),
        }
    }

    fn absorb(&mut self, s: &SpecTx) {
        self.accounts.extend(s.writes_accounts.iter().copied());
        self.slots.extend(s.writes_slots.iter().copied());
        self.wiped.extend(s.wiped.iter().copied());
    }

    fn merge(&mut self, o: &WriteSet) {
        self.accounts.extend(o.accounts.iter().copied());
        self.slots.extend(o.slots.iter().copied());
        self.wiped.extend(o.wiped.iter().copied());
    }
}

/// Whether `s` read or wrote anything an earlier transaction wrote. An account write to `skip`
/// does not count (it is checked by [`rebase`]); a wipe of `skip` does.
fn conflicts(s: &SpecTx, w: &WriteSet, skip: Option<Address>) -> bool {
    let hit = |a: &Address| (w.accounts.contains(a) && Some(*a) != skip) || w.wiped.contains(a);
    s.reads_accounts.keys().any(hit)
        || s.reads_slots
            .iter()
            .any(|k| w.slots.contains(k) || w.wiped.contains(&k.0))
        || s.writes_accounts.iter().any(hit)
        || s.writes_slots
            .iter()
            .any(|k| w.slots.contains(k) || w.wiped.contains(&k.0))
        || s.wiped.iter().any(|a| {
            w.accounts.contains(a) || w.wiped.contains(a) || w.slots.iter().any(|(x, _)| x == a)
        })
}

/// Outcome of a successful parallel path: receipts and cumulative gas, with
/// committed diffs already applied to `overlay`. A fallback (`Ok(None)`) or an error leaves
/// `overlay` untouched.
pub(crate) struct Done {
    pub receipts: Vec<Receipt>,
    pub used: u64,
    pub tx_diffs: Vec<xone_state::StateDiff>,
    pub outputs: Vec<Bytes>,
    pub max_used: Vec<u64>,
    pub halts: Vec<Option<String>>,
    /// Wall time of each transaction, in block order.
    pub times: Vec<std::time::Duration>,
}

enum Req {
    Account(Address, Sender<Option<Account>>),
    Storage(Address, B256, Sender<U256>),
    Code(B256, Sender<Option<Bytes>>),
    HashOf(u64, Sender<Option<B256>>),
    Masternodes(u64, Sender<Option<Vec<Address>>>),
    Standby(u64, Sender<Option<Vec<Address>>>),
    Burn(u64, Sender<Option<U256>>),
    Header(B256, u64, Sender<Option<HeaderView>>),
    Signs(B256, u64, Sender<Option<Vec<SignTx>>>),
}

#[derive(Clone)]
struct Proxy {
    tx: Sender<Req>,
    wide: Vec<(Address, WideBalance)>,
    failed: Arc<AtomicBool>,
}

impl Proxy {
    fn ask<T>(&self, build: impl FnOnce(Sender<T>) -> Req) -> Option<T> {
        let (s, r) = mpsc::channel();
        if self.tx.send(build(s)).is_err() {
            self.failed.store(true, Ordering::Relaxed);
            return None;
        }
        match r.recv() {
            Ok(v) => Some(v),
            Err(_) => {
                self.failed.store(true, Ordering::Relaxed);
                None
            }
        }
    }
}

impl StateRead for Proxy {
    fn account(&self, address: Address) -> Option<Account> {
        self.ask(|s| Req::Account(address, s)).and_then(|x| x)
    }
    fn storage(&self, address: Address, slot: B256) -> U256 {
        match self.ask(|s| Req::Storage(address, slot, s)) {
            Some(v) => v,
            None => U256::ZERO,
        }
    }
}

impl BlockReader for Proxy {
    fn header(&self, hash: B256, number: u64) -> Option<HeaderView> {
        self.ask(|s| Req::Header(hash, number, s)).and_then(|x| x)
    }
    fn sign_txs(&self, hash: B256, number: u64) -> Option<Vec<SignTx>> {
        self.ask(|s| Req::Signs(hash, number, s)).and_then(|x| x)
    }
}

impl Env for Proxy {
    fn hash_of(&self, number: u64) -> Option<B256> {
        self.ask(|s| Req::HashOf(number, s)).and_then(|x| x)
    }
    fn masternodes_at(&self, checkpoint: u64) -> Option<Vec<Address>> {
        self.ask(|s| Req::Masternodes(checkpoint, s))
            .and_then(|x| x)
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        self.wide.clone()
    }
    fn code(&self, hash: B256) -> Option<Bytes> {
        self.ask(|s| Req::Code(hash, s)).and_then(|x| x)
    }
    fn standby_pool(&self, switch: u64) -> Option<Vec<Address>> {
        self.ask(|s| Req::Standby(switch, s)).and_then(|x| x)
    }
    fn burn(&self, number: u64) -> Option<U256> {
        self.ask(|s| Req::Burn(number, s)).and_then(|x| x)
    }
}

/// the parent state and environment, when both are `Sync`, read by the workers directly.
#[derive(Clone, Copy)]
struct Shared<'a> {
    parent: &'a (dyn StateRead + Sync),
    env: &'a (dyn Env + Sync),
    wide: &'a [(Address, WideBalance)],
}

impl StateRead for Shared<'_> {
    fn account(&self, address: Address) -> Option<Account> {
        self.parent.account(address)
    }
    fn storage(&self, address: Address, slot: B256) -> U256 {
        self.parent.storage(address, slot)
    }
}

impl BlockReader for Shared<'_> {
    fn header(&self, hash: B256, number: u64) -> Option<HeaderView> {
        self.env.header(hash, number)
    }
    fn sign_txs(&self, hash: B256, number: u64) -> Option<Vec<SignTx>> {
        self.env.sign_txs(hash, number)
    }
}

impl Env for Shared<'_> {
    fn hash_of(&self, number: u64) -> Option<B256> {
        self.env.hash_of(number)
    }
    fn masternodes_at(&self, checkpoint: u64) -> Option<Vec<Address>> {
        self.env.masternodes_at(checkpoint)
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        self.wide.to_vec()
    }
    fn code(&self, hash: B256) -> Option<Bytes> {
        self.env.code(hash)
    }
    fn standby_pool(&self, switch: u64) -> Option<Vec<Address>> {
        self.env.standby_pool(switch)
    }
    fn burn(&self, number: u64) -> Option<U256> {
        self.env.burn(number)
    }
    fn code_cache(&self) -> Option<&crate::code_cache::CodeCache> {
        self.env.code_cache()
    }
}

fn serve<V: StateRead, E: Env>(parent: &V, env: &E, rx: mpsc::Receiver<Req>) {
    while let Ok(req) = rx.recv() {
        match req {
            Req::Account(a, s) => {
                let _ = s.send(parent.account(a));
            }
            Req::Storage(a, k, s) => {
                let _ = s.send(parent.storage(a, k));
            }
            Req::Code(h, s) => {
                let _ = s.send(env.code(h));
            }
            Req::HashOf(n, s) => {
                let _ = s.send(env.hash_of(n));
            }
            Req::Masternodes(n, s) => {
                let _ = s.send(env.masternodes_at(n));
            }
            Req::Standby(n, s) => {
                let _ = s.send(env.standby_pool(n));
            }
            Req::Burn(n, s) => {
                let _ = s.send(env.burn(n));
            }
            Req::Header(h, n, s) => {
                let _ = s.send(env.header(h, n));
            }
            Req::Signs(h, n, s) => {
                let _ = s.send(env.sign_txs(h, n));
            }
        }
    }
}

/// One worker: speculate each transaction of `part` (starting at block index `start`) on `v`.
#[allow(
    clippy::too_many_arguments,
    reason = "the speculate inputs; same shape as `speculate`"
)]
fn work<R: StateRead + Env>(
    spec: &ChainSpec,
    v: &R,
    r: &XdcRules,
    block: &XdcBlock,
    owner: Option<Address>,
    eip158: bool,
    part: &[Tx],
    start: usize,
    out_tx: Sender<(usize, SpecTx)>,
    err_tx: Sender<ExecError>,
) {
    for (i, t) in part.iter().enumerate() {
        let index = start + i;
        match speculate(
            spec,
            v,
            v,
            v.wide_balances(),
            r,
            block,
            owner,
            eip158,
            t,
            index,
        ) {
            Ok(st) => {
                if out_tx.send((index, st)).is_err() {
                    return;
                }
            }
            Err(e) => {
                let _ = err_tx.send(e);
                return;
            }
        }
    }
}

/// `Ok(None)` means fall back to the serial loop. `Err` is a real execution error.
#[allow(
    clippy::too_many_arguments,
    reason = "the chain spec, the parent view, the block and its execution context; a struct would be a redesign of block execution"
)]
pub(crate) fn try_run<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    txs: &[Tx],
    env: &E,
    r: &XdcRules,
    block: &XdcBlock,
    owner: Option<Address>,
    eip158: bool,
    overlay: &mut Overlay<'_, V, E>,
) -> Result<Option<Done>, ExecError> {
    if !eligible(spec, header, txs, r, parent_view) {
        return Ok(None);
    }
    // block-start writes (TIPSigning wipe, XDC Prague pre-execution, EIP-8253, EIP-4788 and
    // EIP-2935 system calls) are in `overlay`, not in the parent view the workers read. They count
    // as written before transaction 0, so a transaction that read one is re-run on top of them.
    let start = overlay.peek_diff();
    // code installed before the first transaction is only in the overlay; keep that block serial
    if start.accounts.iter().any(|(a, x)| {
        x.as_ref().is_some_and(|x| {
            x.code_hash != alloy_primitives::KECCAK256_EMPTY
                && parent_view.account(*a).map(|p| p.code_hash) != Some(x.code_hash)
        })
    }) {
        return Ok(None);
    }

    let wide = env.wide_balances();
    let failed = Arc::new(AtomicBool::new(false));
    let (req_tx, req_rx) = mpsc::channel();
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    let n = txs.len();
    let cores = xone_primitives::cpus::cpus().min(WORKERS_MAX).min(n).max(1);
    let chunk = n.div_ceil(cores);

    let shared = parent_view.as_sync().zip(env.as_sync());
    let panicked = std::thread::scope(|s| {
        let mut joins = Vec::new();
        for (c, part) in txs.chunks(chunk).enumerate() {
            let start = c * chunk;
            let out_tx = out_tx.clone();
            let err_tx = err_tx.clone();
            joins.push(match shared {
                Some((parent, env)) => {
                    let v = Shared {
                        parent,
                        env,
                        wide: &wide,
                    };
                    s.spawn(move || {
                        work(
                            spec, &v, r, block, owner, eip158, part, start, out_tx, err_tx,
                        )
                    })
                }
                None => {
                    let v = Proxy {
                        tx: req_tx.clone(),
                        wide: wide.clone(),
                        failed: Arc::clone(&failed),
                    };
                    s.spawn(move || {
                        work(
                            spec, &v, r, block, owner, eip158, part, start, out_tx, err_tx,
                        )
                    })
                }
            });
        }
        drop(req_tx);
        drop(out_tx);
        drop(err_tx);
        if shared.is_none() {
            serve(parent_view, env, req_rx);
        }
        joins.into_iter().any(|h| h.join().is_err())
    });
    if panicked || failed.load(Ordering::Relaxed) {
        return Ok(None);
    }

    let mut specs: Vec<Option<SpecTx>> = (0..n).map(|_| None).collect();
    for (index, st) in out_rx {
        if index < specs.len() {
            specs[index] = Some(st);
        }
    }
    // a speculation runs on the parent state, so its error (a later nonce of a sender whose
    // earlier transaction is in another chunk) is not final: the serial loop decides the block
    if err_rx.try_recv().is_ok() {
        return Ok(None);
    }
    if specs.iter().any(|s| s.is_none()) {
        return Ok(None);
    }

    let mut writes = WriteSet::new();
    writes.accounts.extend(start.accounts.keys().copied());
    writes.slots.extend(start.storage.keys().copied());
    writes.wiped.extend(start.wiped.iter().copied());
    writes.wiped.extend(
        start
            .accounts
            .iter()
            .filter(|(_, x)| x.is_none())
            .map(|(a, _)| *a),
    );
    let mut committed: Vec<StateDiff> = Vec::new();
    // the caller's overlay is the live EVM state, and `Ok(None)` makes the caller run the
    // serial loop on it from transaction 0. Nothing is written to it until every transaction has
    // been validated; the re-speculation reads `committed`, not the overlay.
    let mut codes: Vec<BTreeMap<B256, Bytes>> = Vec::new();
    let mut receipts = Vec::with_capacity(n);
    let mut outputs = Vec::with_capacity(n);
    let mut max_used = Vec::with_capacity(n);
    let mut halts = Vec::with_capacity(n);
    let mut times = Vec::with_capacity(n);
    let mut used = 0u64;
    let mut retries = 0usize;
    let mut latest: BTreeMap<Address, Option<Account>> = start.accounts.clone();
    // Per committed transaction, what it wrote; and per speculation, the version of the state it
    // read: 0 is the parent view, `k + 1` the block-start writes plus the first `k` committed
    // transactions. A speculation is checked only against the writes made after its version.
    let mut per_tx: Vec<WriteSet> = Vec::with_capacity(n);
    let mut version = vec![0usize; n];
    for (index, t) in txs.iter().enumerate() {
        check_denylist(spec, header.number, index, t.from, t.to)?;
        if t.gas > header.gas_limit.saturating_sub(used) {
            return Err(ExecError::GasLimitReached { index });
        }
        let mut st = match specs[index].take() {
            Some(s) => s,
            None => return Ok(None),
        };
        let since;
        let seen = match version[index] {
            0 => &writes,
            v => {
                since = per_tx[v - 1..].iter().fold(WriteSet::new(), |mut a, p| {
                    a.merge(p);
                    a
                });
                &since
            }
        };
        if conflicts(&st, seen, None) && !rebase(&mut st, t, seen, &latest) {
            #[cfg(test)]
            RESPECULATED.with(|c| c.set(c.get() + 1));
            retries += 1;
            if retries > RETRY_BUDGET {
                return Ok(None);
            }
            // the block-start writes, then the committed transactions
            let diffs: Vec<StateDiff> = std::iter::once(start.clone())
                .chain(committed.iter().cloned())
                .collect();
            // the re-speculation reads the parent's code store, which lacks the code an earlier
            // transaction of this block deployed or delegated to
            // ponytail: the whole block runs serial; resolve code through `codes` if this is hot
            if codes.iter().flatten().any(|(h, _)| env.code(*h).is_none()) {
                return Ok(None);
            }
            let wide_now = committed_wide(&wide, &diffs);
            let first = st.took;
            // idle workers re-execute the next transactions that will conflict, on the same base
            let mut redo = match (shared, version[index]) {
                (Some((parent, senv)), 0) => idle_respeculate(
                    spec, parent, senv, &diffs, &wide_now, r, block, owner, eip158, txs, &specs,
                    &version, &writes, &st, index, cores,
                ),
                _ => HashMap::new(),
            };
            st = match redo.remove(&index) {
                Some(s) => s,
                None => {
                    let base = OverlayRead {
                        base: parent_view,
                        diffs,
                    };
                    speculate(
                        spec, &base, env, wide_now, r, block, owner, eip158, t, index,
                    )?
                }
            };
            st.took += first;
            for (j, s) in redo {
                specs[j] = Some(s);
                version[j] = index + 1;
            }
        }
        if !credit_fee(&mut st, &latest, parent_view, eip158) {
            return Ok(None);
        }
        latest.extend(st.diff.accounts.iter().map(|(a, v)| (*a, v.clone())));
        used += st.gas;
        receipts.push(Receipt::new(
            t.ty,
            st.success,
            if r.eip8116 { st.gas } else { used },
            st.gas,
            st.logs.clone(),
        ));
        outputs.push(std::mem::take(&mut st.output));
        max_used.push(st.max_used);
        halts.push(st.halt.take());
        times.push(st.took);
        writes.absorb(&st);
        let mut one = WriteSet::new();
        one.absorb(&st);
        per_tx.push(one);
        committed.push(st.diff);
        codes.push(st.codes);
    }
    for (diff, c) in committed.iter().zip(codes) {
        overlay.apply_committed(diff.clone(), c);
    }
    SPEC_BLOCKS.fetch_add(1, Ordering::Relaxed);
    Ok(Some(Done {
        receipts,
        used,
        tx_diffs: committed,
        outputs,
        max_used,
        halts,
        times,
    }))
}

fn eligible<V: StateRead>(
    spec: &ChainSpec,
    header: &Header,
    txs: &[Tx],
    r: &XdcRules,
    parent_view: &V,
) -> bool {
    if txs.len() < 2 {
        return false;
    }
    // a timestamp-activated Amsterdam (`amsterdamTime`) too: without its verified list the
    // block has no two-dimensional gas or access list here
    if spec.is_amsterdam_at(header.number, header.timestamp) {
        return false;
    }
    // a pre-Byzantium receipt carries the state root after its transaction, which only the
    // serial loop computes
    if !spec.byzantium.is_active(header.number) {
        return false;
    }
    // a sender with two transactions fails its later nonce on the parent state, and a
    // transaction to another one's sender conflicts with it; either sends the block to the serial
    // loop after every worker has speculated. Decide it before spawning any worker.
    let senders: std::collections::HashSet<Address> = txs.iter().map(|t| t.from).collect();
    if senders.len() != txs.len()
        || txs
            .iter()
            .any(|t| t.to.is_some_and(|to| senders.contains(&to)))
    {
        return false;
    }
    plain_evm(spec, txs, r, parent_view)
}

/// Every transaction runs in the EVM and none pays its fee in a TRC21 token.
fn plain_evm<V: StateRead>(spec: &ChainSpec, txs: &[Tx], r: &XdcRules, parent_view: &V) -> bool {
    let issuer = xone_state::system_contracts::trc21_issuer::issuer(spec);
    let tokens_fee = xone_state::system_contracts::trc21_issuer::capacities(parent_view, issuer);
    for t in txs {
        match route(r, t.to) {
            Route::Evm => {}
            _ => return false,
        }
        // an EIP-8141 frame transaction (an XDC chain with `bogotaTime`) runs on the serial
        // loop's frame path only; a worker would run it as a plain call
        if t.frame.is_some() {
            return false;
        }
        if t.to.is_some_and(|to| tokens_fee.contains_key(&to)) {
            return false;
        }
        // apply-token probes run on the state before the tx and fail the block; keep them serial
        if crate::apply_token::is_apply_tx(spec, t) {
            return false;
        }
        // the serial path refuses it at full width; the EVM sees saturated fee fields
        if t.tip_above_fee_cap() {
            return false;
        }
        // a field saturated at decode (wider than 256 bits) is refused at its index on the serial
        // path; keep such a transaction out of speculation
        if t.value == U256::MAX || t.gas_price == U256::MAX || t.priority_fee == Some(U256::MAX) {
            return false;
        }
    }
    true
}

/// The wide accounts as the committed transactions left them: the parent's list, then each
/// committed write (a re-speculation must not see the parent's true balance of an account an
/// earlier transaction changed).
fn committed_wide(
    parent: &[(Address, WideBalance)],
    committed: &[StateDiff],
) -> Vec<(Address, WideBalance)> {
    let mut side: BTreeMap<Address, WideBalance> = parent.iter().cloned().collect();
    for (a, acct) in committed.iter().flat_map(|d| &d.accounts) {
        match acct {
            Some(x) if x.balance.is_wide() => side.insert(*a, x.balance.clone()),
            _ => side.remove(a),
        };
    }
    side.into_iter().collect()
}

/// What a speculative run hands back: gas, success, logs, output and the geth halt text.
type Ran = (
    xone_evm::engine::TxGas,
    bool,
    Vec<alloy_primitives::Log>,
    Bytes,
    Option<String>,
);

/// Split a speculative transaction's outcome as the serial loop does.
fn outcome<E>(
    r: Result<xone_evm::engine::TxOutcome, xone_evm::engine::TxError<E>>,
    index: usize,
) -> Result<Ran, ExecError>
where
    ExecError: From<E>,
{
    use xone_evm::engine::{TxEnd, TxError};
    let o = r.map_err(|e| match e {
        TxError::State(e) => ExecError::from(e),
        TxError::Evm(reason) => evm_error(index, reason),
    })?;
    Ok(match o.end {
        TxEnd::Success { logs, output } => (o.gas, true, logs, output, None),
        TxEnd::Revert(output) => (o.gas, false, vec![], output, None),
        TxEnd::Halt(h) => (o.gas, false, vec![], Bytes::new(), Some(h.geth_text())),
    })
}

/// `--exec.backend evm2`: run `t` on evm2 on `overlay` as the serial loop does
/// ([`super::engine2::run`], untraced; `defer_fee` holds the fee recipient's credit back).
/// `Ok(None)` with revm selected, or when evm2 refuses the transaction: nothing was committed and
/// the caller runs it on revm on the same overlay.
#[allow(clippy::too_many_arguments, reason = "the inputs of `engine2::run`")]
fn on_evm2<V: StateRead, E: Env>(
    overlay: &mut Overlay<'_, V, E>,
    spec: &ChainSpec,
    r: &XdcRules,
    block: &XdcBlock,
    owner: Option<Address>,
    wide: &mut BTreeSet<Address>,
    t: &Tx,
    eip158: bool,
    index: usize,
    defer_fee: bool,
) -> Result<Option<super::engine2::Ran>, ExecError> {
    if super::engine2::backend() != xone_evm::api::Engine::Evm2 {
        return Ok(None);
    }
    super::engine2::run(
        overlay,
        spec,
        r,
        block,
        owner,
        wide,
        t,
        None,
        0,
        eip158,
        index,
        None::<&mut super::TxTracer>,
        None,
        defer_fee,
    )
}

/// What one transaction read (recorded) and changed on its own overlay.
fn recorded<V: StateRead, E: Env>(
    db: &mut Overlay<'_, V, E>,
) -> (crate::overlay::Reads, StateDiff, BTreeMap<B256, Bytes>) {
    // no reads recorded is an empty set, not a fault (the R3 ban on unwrap_or_default is for values whose absence is an error)
    #[allow(clippy::manual_unwrap_or_default)]
    let reads = match db.take_reads() {
        Some(r) => r,
        None => crate::overlay::Reads::default(),
    };
    let (diff, codes) = db.take();
    (reads, diff, codes)
}

#[allow(
    clippy::too_many_arguments,
    reason = "the chain spec, the parent view, the block and its execution context; a struct would be a redesign of block execution"
)]
fn speculate<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    env: &E,
    wide: Vec<(Address, WideBalance)>,
    r: &XdcRules,
    block: &XdcBlock,
    owner: Option<Address>,
    eip158: bool,
    t: &Tx,
    index: usize,
) -> Result<SpecTx, ExecError> {
    let clock = std::time::Instant::now();
    let mut overlay = Overlay::new(parent_view, env);
    overlay.record();
    let mut wide_set: BTreeSet<Address> = wide
        .iter()
        .filter(|(_, w)| w.is_wide())
        .map(|(a, _)| *a)
        .collect();
    if let Some(x) = on_evm2(
        &mut overlay,
        spec,
        r,
        block,
        owner,
        &mut wide_set,
        t,
        eip158,
        index,
        true,
    )? {
        let (reads, diff, codes) = recorded(&mut overlay);
        return Ok(SpecTx {
            reads_accounts: reads.accounts,
            reads_slots: reads.slots.keys().copied().collect(),
            writes_accounts: diff.accounts.keys().copied().collect(),
            writes_slots: diff.storage.keys().copied().collect(),
            wiped: diff.wiped.clone(),
            diff,
            codes,
            gas: x.gas,
            success: x.success,
            logs: x.logs,
            output: x.output,
            halt: x.halt,
            max_used: x.total_gas_spent,
            fee: x.fee,
            took: clock.elapsed(),
        });
    }
    let tracer = super::TxTracer::new(None);
    let mut evm = build_evm_inspected(overlay, spec, r.clone(), block, owner, tracer);
    for (a, w) in wide {
        evm.set_wide(a, w);
    }
    evm.chain().token_fee = None;
    evm.chain().defer_fee = true;
    evm.set_tx(tx_env(spec, t));
    let (split, success, logs, output, halt) = outcome(evm.run_tx(), index)?;
    super::engine2::revm_ran(index);
    let gas = split.used;
    let fee = evm.chain().fee_out.take();
    evm.commit_tx(eip158)?;
    let (reads, diff, codes) = recorded(evm.block_state());
    Ok(SpecTx {
        reads_accounts: reads.accounts,
        reads_slots: reads.slots.keys().copied().collect(),
        writes_accounts: diff.accounts.keys().copied().collect(),
        writes_slots: diff.storage.keys().copied().collect(),
        wiped: diff.wiped.clone(),
        diff,
        codes,
        gas,
        success,
        logs,
        output,
        halt,
        max_used: split.total_spent,
        fee,
        took: clock.elapsed(),
    })
}

/// Re-executes transaction `index` and up to `cores - 1` later ones on the state after the
/// committed transactions (`diffs`). A later transaction is picked when its speculation conflicts
/// with the committed writes and not with the stale writes of `index..j`, so it is valid at its
/// version unless a transaction in between changes; a plain value transfer is left to [`rebase`]. The result carries no verdict: the committer
/// validates it against the writes after its version. An error or a panic drops that entry and
/// the committer re-executes it itself.
#[allow(
    clippy::too_many_arguments,
    reason = "the execution context of one block"
)]
fn idle_respeculate(
    spec: &ChainSpec,
    parent: &(dyn StateRead + Sync),
    env: &(dyn Env + Sync),
    diffs: &[StateDiff],
    wide: &[(Address, WideBalance)],
    r: &XdcRules,
    block: &XdcBlock,
    owner: Option<Address>,
    eip158: bool,
    txs: &[Tx],
    specs: &[Option<SpecTx>],
    version: &[usize],
    writes: &WriteSet,
    stale: &SpecTx,
    index: usize,
    cores: usize,
) -> HashMap<usize, SpecTx> {
    // the stale writes of `index..j`: a later transaction that conflicts with them reads a value
    // that `index` or a transaction after it still changes, so its result here is thrown away
    let mut between = WriteSet::new();
    between.absorb(stale);
    let mut picked = vec![index];
    for j in index + 1..txs.len().min(index + cores) {
        let Some(s) = specs[j].as_ref().filter(|_| version[j] == 0) else {
            continue;
        };
        let plain = txs[j].to.is_some() && txs[j].data.is_empty() && !txs[j].value.is_zero();
        if !plain && conflicts(s, writes, None) && !conflicts(s, &between, None) {
            picked.push(j);
        }
        between.absorb(s);
    }
    if picked.len() < 2 {
        return HashMap::new();
    }
    #[cfg(test)]
    IDLE_BATCHES.with(|c| c.set(c.get() + 1));
    let view = Shared { parent, env, wide };
    let base = OverlayRead {
        base: view,
        diffs: diffs.to_vec(),
    };
    std::thread::scope(|s| {
        let hs: Vec<_> = picked
            .iter()
            .map(|&j| {
                let (base, view) = (&base, &view);
                let wide = wide.to_vec();
                let t = &txs[j];
                (
                    j,
                    s.spawn(move || {
                        speculate(spec, base, view, wide, r, block, owner, eip158, t, j)
                    }),
                )
            })
            .collect();
        hs.into_iter()
            .filter_map(|(j, h)| h.join().ok()?.ok().map(|x| (j, x)))
            .collect()
    })
}

/// Balance-delta rebase: a value transfer to an account without code only adds `t.value` to
/// it. When that recipient is the transaction's only conflict, the committed recipient plus
/// `t.value` is what the serial loop gives, so the speculation is kept without re-execution.
/// A missing account counts as an empty one: a top-level transfer creates it at no extra gas.
/// A wide balance is rebased through `WideBalance::checked_add` (bound 2^264); a sum above the
/// bound, a balance that crosses 2^256 either way, a zero value or a sender paying itself
/// re-executes instead.
fn rebase(
    st: &mut SpecTx,
    t: &Tx,
    w: &WriteSet,
    latest: &BTreeMap<Address, Option<Account>>,
) -> bool {
    let Some(to) = t.to else {
        return false;
    };
    if to == t.from || t.value.is_zero() || conflicts(st, w, Some(to)) {
        return false;
    }
    let (Some(read), Some(now), Some(Some(wrote))) = (
        st.reads_accounts.get(&to),
        latest.get(&to),
        st.diff.accounts.get(&to),
    ) else {
        return false;
    };
    // a missing account is the empty one the transfer creates, as `Overlay::credit` does
    #[allow(clippy::manual_unwrap_or_default)]
    let empty = |a: &Option<Account>| match a {
        Some(a) => a.clone(),
        None => Account::default(),
    };
    let (read, now) = (empty(read), empty(now));
    let no_code = |a: &Account| a.code_hash == alloy_primitives::KECCAK256_EMPTY;
    let Ok(credited) = read.balance.checked_add(t.value) else {
        return false;
    };
    let Ok(balance) = now.balance.checked_add(t.value) else {
        return false;
    };
    let same_but_balance = Account {
        balance: credited.clone(),
        ..read.clone()
    } == *wrote;
    if !(same_but_balance
        && no_code(&read)
        && no_code(&now)
        && read.balance.is_wide() == credited.is_wide()
        && now.balance.is_wide() == balance.is_wide())
    {
        return false;
    }
    let rebased = Account { balance, ..now };
    st.diff.accounts.insert(to, Some(rebased));
    true
}

#[cfg(test)]
thread_local! {
    /// Idle batches started by [`try_run`] on this thread.
    static IDLE_BATCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Transactions re-executed by [`try_run`] on this thread.
    static RESPECULATED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Applies the held-back fee credit of `st` on top of its own writes, the committed ones
/// (`latest`) and the parent, as the serial handler's `incr_balance` would. `false` sends
/// the block to the serial loop: a zero credit that would delete an empty account (EIP-161) or a
/// balance above the bound.
fn credit_fee<V: StateRead>(
    st: &mut SpecTx,
    latest: &BTreeMap<Address, Option<Account>>,
    parent: &V,
    eip158: bool,
) -> bool {
    let Some((who, amount)) = st.fee else {
        return true;
    };
    let prior = match st.diff.accounts.get(&who) {
        Some(a) => a.clone(),
        None => match latest.get(&who) {
            Some(a) => a.clone(),
            None => parent.account(who),
        },
    };
    if amount.is_zero() {
        let empty = prior.as_ref().is_some_and(|a| {
            a.nonce == 0
                && a.balance == WideBalance::default()
                && a.code_hash == alloy_primitives::KECCAK256_EMPTY
        });
        return !(eip158 && empty);
    }
    // an author that does not exist yet is created by the credit, as `Overlay::credit` does
    #[allow(clippy::manual_unwrap_or_default)]
    let mut acc = match prior {
        Some(a) => a,
        None => Account::default(),
    };
    acc.balance = match acc.balance.checked_add(amount) {
        Ok(b) => b,
        Err(_) => return false,
    };
    st.diff.accounts.insert(who, Some(acc));
    st.writes_accounts.insert(who);
    true
}

/// Mean gas per transaction below which an Amsterdam block runs serially: transfer
/// blocks were 15-20 % slower BAL-scheduled than serial in `bal_bench`.
/// The tests and `bal_bench` exercise the list path itself on every block shape (0).
fn bal_min_gas_per_tx() -> u64 {
    if cfg!(test) {
        0
    } else {
        100_000
    }
}

/// Blocks the speculative path ([`try_run`]) ran, for the benchmark and the tests.
static SPEC_BLOCKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many blocks the speculative path has run in this process (not the BAL-scheduled ones,
/// [`bal_blocks`]).
pub fn speculative_blocks() -> u64 {
    SPEC_BLOCKS.load(Ordering::Relaxed)
}

/// Blocks the BAL-scheduled path ran, for the benchmark and the fixture runner.
static BAL_BLOCKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many blocks the BAL-scheduled path has run in this process.
pub fn bal_blocks() -> u64 {
    BAL_BLOCKS.load(Ordering::Relaxed)
}

/// the state before block access index `upto + 1`: the parent with every change the
/// verified list records at an index up to `upto`. Transaction `i` reads the writes of the ones
/// before it from the list, so no transaction waits for another: the list resolves the dependency
/// graph of the block. What each transaction then writes is checked against the list.
#[derive(Clone, Copy)]
struct BalView<'a> {
    base: Shared<'a>,
    bal: &'a Bal,
    codes: &'a HashMap<B256, Bytes>,
    upto: u32,
}

fn latest<T>(m: &BTreeMap<u32, T>, upto: u32) -> Option<&T> {
    m.range(..=upto).next_back().map(|(_, v)| v)
}

impl StateRead for BalView<'_> {
    fn account(&self, a: Address) -> Option<Account> {
        let base = self.base.account(a);
        let Some(x) = self.bal.get(a) else {
            return base;
        };
        let balance = latest(&x.balance, self.upto);
        let nonce = latest(&x.nonce, self.upto);
        let code = latest(&x.code, self.upto);
        if balance.is_none() && nonce.is_none() && code.is_none() {
            return base;
        }
        // an account the list creates starts empty, as `Overlay` creates one
        #[allow(clippy::manual_unwrap_or_default)]
        let mut acc = match base {
            Some(acc) => acc,
            None => Account::default(),
        };
        if let Some(b) = balance {
            acc.balance = WideBalance::from(*b);
        }
        if let Some(n) = nonce {
            acc.nonce = *n;
        }
        if let Some(c) = code {
            acc.code_hash = if c.is_empty() {
                alloy_primitives::KECCAK256_EMPTY
            } else {
                alloy_primitives::keccak256(c)
            };
        }
        Some(acc)
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        match self
            .bal
            .get(a)
            .and_then(|x| x.writes.get(&k))
            .and_then(|w| latest(w, self.upto))
        {
            Some(v) => *v,
            None => self.base.storage(a, k),
        }
    }
}

impl BlockReader for BalView<'_> {
    fn header(&self, hash: B256, number: u64) -> Option<HeaderView> {
        self.base.header(hash, number)
    }
    fn sign_txs(&self, hash: B256, number: u64) -> Option<Vec<SignTx>> {
        self.base.sign_txs(hash, number)
    }
}

impl Env for BalView<'_> {
    fn hash_of(&self, number: u64) -> Option<B256> {
        self.base.hash_of(number)
    }
    fn masternodes_at(&self, checkpoint: u64) -> Option<Vec<Address>> {
        self.base.masternodes_at(checkpoint)
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        vec![]
    }
    fn code(&self, hash: B256) -> Option<Bytes> {
        match self.codes.get(&hash) {
            Some(c) => Some(c.clone()),
            None => self.base.code(hash),
        }
    }
    fn standby_pool(&self, switch: u64) -> Option<Vec<Address>> {
        self.base.standby_pool(switch)
    }
    fn burn(&self, number: u64) -> Option<U256> {
        self.base.burn(number)
    }
    fn code_cache(&self) -> Option<&crate::code_cache::CodeCache> {
        self.base.code_cache()
    }
}

/// Whether every change of `diff` is the value the list gives after it (`after`). A wiped storage
/// or a deleted account is left to the serial loop.
fn agrees(after: &BalView<'_>, diff: &StateDiff) -> bool {
    diff.wiped.is_empty()
        && diff
            .accounts
            .iter()
            .all(|(a, acc)| match (acc, after.account(*a)) {
                (Some(x), Some(y)) => {
                    x.balance == y.balance && x.nonce == y.nonce && x.code_hash == y.code_hash
                }
                (None, None) => true,
                _ => false,
            })
        && diff
            .storage
            .iter()
            .all(|((a, k), v)| after.storage(*a, *k) == *v)
}

struct BalTx {
    gas: u64,
    regular: u64,
    state: u64,
    success: bool,
    logs: Vec<alloy_primitives::Log>,
    output: Bytes,
    halt: Option<String>,
    max_used: u64,
    diff: StateDiff,
    codes: BTreeMap<B256, Bytes>,
    bal: Bal,
    took: std::time::Duration,
}

/// Transaction `index` on the state the list gives before it; its own list is recorded as the
/// serial loop records it (`finalise_bal`).
#[allow(
    clippy::too_many_arguments,
    reason = "the speculate inputs; same shape as `speculate`"
)]
fn bal_tx(
    spec: &ChainSpec,
    view: &BalView<'_>,
    r: &XdcRules,
    block: &XdcBlock,
    owner: Option<Address>,
    eip158: bool,
    t: &Tx,
    index: usize,
) -> Result<BalTx, ExecError> {
    let clock = std::time::Instant::now();
    let at = u32::try_from(index + 1).map_err(|_| ExecError::Unsupported("block access index"))?;
    let mut overlay = Overlay::new(view, view);
    overlay.record();
    // no wide balance reaches this path (`try_run_bal`)
    let mut wide = BTreeSet::new();
    if let Some(x) = on_evm2(
        &mut overlay,
        spec,
        r,
        block,
        owner,
        &mut wide,
        t,
        eip158,
        index,
        false,
    )? {
        let mut bal = Bal::default();
        super::finalise_bal(&mut bal, at, &mut overlay, BTreeMap::new())?;
        let (diff, codes) = overlay.take();
        return Ok(BalTx {
            gas: x.gas,
            regular: x.execution_gas,
            state: x.state_gas,
            success: x.success,
            logs: x.logs,
            output: x.output,
            halt: x.halt,
            max_used: x.total_gas_spent,
            diff,
            codes,
            bal,
            took: clock.elapsed(),
        });
    }
    let tracer = super::TxTracer::new(None);
    let mut evm = build_evm_inspected(overlay, spec, r.clone(), block, owner, tracer);
    evm.set_tx(tx_env(spec, t));
    let (split, success, logs, output, halt) = outcome(evm.run_tx(), index)?;
    super::engine2::revm_ran(index);
    evm.commit_tx(eip158)?;
    let db = evm.block_state();
    let mut bal = Bal::default();
    super::finalise_bal(&mut bal, at, db, BTreeMap::new())?;
    let (diff, codes) = db.take();
    Ok(BalTx {
        gas: split.used,
        regular: split.block_regular,
        state: split.block_state,
        success,
        logs,
        output,
        halt,
        max_used: split.total_spent,
        diff,
        codes,
        bal,
        took: clock.elapsed(),
    })
}

/// Outcome of the BAL-scheduled path: receipts, the two gas sums and the per-transaction lists to
/// add to the block's list in order; the diffs are already applied to `overlay`.
pub(crate) struct BalDone {
    pub receipts: Vec<Receipt>,
    pub used: u64,
    pub regular: u64,
    pub state: u64,
    pub tx_diffs: Vec<StateDiff>,
    pub bals: Vec<Bal>,
    pub outputs: Vec<Bytes>,
    pub max_used: Vec<u64>,
    pub halts: Vec<Option<String>>,
    /// Wall time of each transaction, in block order.
    pub times: Vec<std::time::Duration>,
}

/// an Amsterdam block whose verified list is `list`. Every transaction runs at once on the
/// state the list gives before it ([`BalView`]). The run is kept only when the changes of each
/// transaction are exactly the list's at its index and agree with its diff, and the pre-execution
/// changes in `overlay` (and in `built`, index 0) are the list's too: by induction every
/// transaction then read the state the serial loop gives it. Anything else (a transaction error,
/// a mismatch, a special or TRC21 transaction, a wide balance, a view that is not `Sync`) is
/// `Ok(None)`, and the serial loop runs on the untouched overlay.
#[allow(
    clippy::too_many_arguments,
    reason = "the chain spec, the parent view, the block and its execution context; a struct would be a redesign of block execution"
)]
pub(crate) fn try_run_bal<V: StateRead, E: Env>(
    spec: &ChainSpec,
    parent_view: &V,
    header: &Header,
    txs: &[Tx],
    env: &E,
    r: &XdcRules,
    block: &XdcBlock,
    owner: Option<Address>,
    eip158: bool,
    list: &Bal,
    built: &Bal,
    overlay: &mut Overlay<'_, V, E>,
) -> Result<Option<BalDone>, ExecError> {
    let n = txs.len();
    let Some((parent, env_sync)) = parent_view.as_sync().zip(env.as_sync()) else {
        return Ok(None);
    };
    // ponytail: light transactions (transfers) run faster serially than the per-transaction
    // overhead of a worker; a mean below this gas per transaction stays serial (bal_bench)
    if n < 2
        || header.gas_used / u64::try_from(n).unwrap_or(u64::MAX) < bal_min_gas_per_tx()
        || u32::try_from(n + 1).is_err()
        || !env.wide_balances().is_empty()
        || !plain_evm(spec, txs, r, parent_view)
        // Bogota adoptions and frame transactions are recorded by the serial loop only
        || r.bogota
    {
        return Ok(None);
    }
    let codes: HashMap<B256, Bytes> = list
        .iter()
        .flat_map(|(_, x)| x.code.values())
        .filter(|c| !c.is_empty())
        .map(|c| (alloy_primitives::keccak256(c), c.clone()))
        .collect();
    let counts = list.change_counts();
    let want = |i: u32| counts.get(&i).copied().unwrap_or(0);
    let view = |upto: u32| BalView {
        base: Shared {
            parent,
            env: env_sync,
            wide: &[],
        },
        bal: list,
        codes: &codes,
        upto,
    };
    if !built.changes_match(list, 0, want(0)) || !agrees(&view(0), &overlay.peek_diff()) {
        return Ok(None);
    }

    let next = std::sync::atomic::AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let (out_tx, out_rx) = mpsc::channel();
    let cores = xone_primitives::cpus::cpus().min(WORKERS_MAX).min(n);
    let panicked = std::thread::scope(|s| {
        let joins: Vec<_> = (0..cores)
            .map(|_| {
                let out_tx = out_tx.clone();
                let (next, stop, view, want) = (&next, &stop, &view, &want);
                s.spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        // `n + 1` fits a u32 (checked above)
                        let (Some(t), Ok(at)) = (txs.get(i), u32::try_from(i)) else {
                            return;
                        };
                        let ok = match bal_tx(spec, &view(at), r, block, owner, eip158, t, i) {
                            Ok(x)
                                if x.bal.changes_match(list, at + 1, want(at + 1))
                                    && agrees(&view(at + 1), &x.diff) =>
                            {
                                out_tx.send((i, x)).is_ok()
                            }
                            _ => false,
                        };
                        if !ok {
                            stop.store(true, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        drop(out_tx);
        joins.into_iter().any(|h| h.join().is_err())
    });
    if panicked || stop.load(Ordering::Relaxed) {
        return Ok(None);
    }
    let mut runs: Vec<Option<BalTx>> = (0..n).map(|_| None).collect();
    for (i, x) in out_rx {
        runs[i] = Some(x);
    }
    let mut done = BalDone {
        receipts: Vec::with_capacity(n),
        used: 0,
        regular: 0,
        state: 0,
        tx_diffs: Vec::with_capacity(n),
        bals: Vec::with_capacity(n),
        outputs: Vec::with_capacity(n),
        max_used: Vec::with_capacity(n),
        halts: Vec::with_capacity(n),
        times: Vec::with_capacity(n),
    };
    let mut ready = Vec::with_capacity(n);
    for ((index, t), x) in txs.iter().enumerate().zip(runs) {
        let Some(x) = x else {
            return Ok(None);
        };
        // the serial loop gives these errors their exact place in the block
        if check_denylist(spec, header.number, index, t.from, t.to).is_err()
            || !super::amsterdam_fits(t.gas, header.gas_limit, done.regular, done.state)
        {
            return Ok(None);
        }
        done.used += x.gas;
        done.regular += x.regular;
        done.state += x.state;
        done.receipts.push(Receipt::new(
            t.ty,
            x.success,
            if r.eip8116 { x.gas } else { done.used },
            x.gas,
            x.logs,
        ));
        done.outputs.push(x.output);
        done.max_used.push(x.max_used);
        done.halts.push(x.halt);
        done.times.push(x.took);
        done.bals.push(x.bal);
        ready.push((x.diff, x.codes));
    }
    for (diff, codes) in ready {
        overlay.apply_committed(diff.clone(), codes);
        done.tx_diffs.push(diff);
    }
    BAL_BLOCKS.fetch_add(1, Ordering::Relaxed);
    Ok(Some(done))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blank_spec(reads: BTreeSet<Address>, writes: BTreeSet<Address>) -> SpecTx {
        SpecTx {
            reads_accounts: reads.into_iter().map(|a| (a, None)).collect(),
            reads_slots: BTreeSet::new(),
            writes_accounts: writes,
            writes_slots: BTreeSet::new(),
            wiped: BTreeSet::new(),
            diff: StateDiff::default(),
            codes: BTreeMap::new(),
            gas: 0,
            success: true,
            logs: vec![],
            output: Bytes::new(),
            halt: None,
            max_used: 0,
            fee: None,
            took: std::time::Duration::ZERO,
        }
    }

    #[test]
    fn write_write_and_read_write_conflict() {
        let a = Address::repeat_byte(1);
        let b = Address::repeat_byte(2);
        let first = blank_spec(BTreeSet::from([a]), BTreeSet::from([a]));
        let mut w = WriteSet::new();
        w.absorb(&first);
        let other = blank_spec(BTreeSet::from([b]), BTreeSet::from([b]));
        assert!(!conflicts(&other, &w, None));
        let collide = blank_spec(BTreeSet::from([a]), BTreeSet::from([a]));
        assert!(conflicts(&collide, &w, None));
        assert!(!conflicts(&collide, &w, Some(a)));
    }

    /// The flag is process-wide; the tests that read or set it run one at a time.
    static FLAG: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn default_is_off() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!enabled());
    }

    #[derive(Default)]
    struct Mem {
        accounts: BTreeMap<Address, Account>,
        /// Offer itself as a `Sync` view (the shared path); off, the workers use the proxy.
        sync: bool,
        /// The thread that runs the block; a read from any other thread is a worker's own read.
        caller: Option<std::thread::ThreadId>,
        codes: BTreeMap<B256, Bytes>,
        slots: BTreeMap<(Address, B256), U256>,
        wide: Vec<(Address, WideBalance)>,
    }

    /// Parent-state reads made off the caller thread (set under `FLAG`).
    static WORKER_READS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    impl StateRead for Mem {
        fn as_sync(&self) -> Option<&(dyn StateRead + Sync)> {
            self.sync.then_some(self)
        }
        fn account(&self, a: Address) -> Option<Account> {
            if self
                .caller
                .is_some_and(|c| c != std::thread::current().id())
            {
                WORKER_READS.fetch_add(1, Ordering::Relaxed);
            }
            self.accounts.get(&a).cloned()
        }
        fn storage(&self, a: Address, k: B256) -> U256 {
            self.slots.get(&(a, k)).copied().unwrap_or(U256::ZERO)
        }
        fn root_with(&self, _: &StateDiff) -> Result<B256, xone_state::Missing> {
            // No trie here: the tests compare the diffs themselves.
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
        fn as_sync(&self) -> Option<&(dyn Env + Sync)> {
            self.sync.then_some(self)
        }
        fn hash_of(&self, _: u64) -> Option<B256> {
            None
        }
        fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
            None
        }
        fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
            self.wide.clone()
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

    /// `n` plain transfers from `n` funded senders on Ethereum mainnet rules between Berlin and
    /// London. Every transaction pays its fee to the coinbase, which the parallel path credits in
    /// block order. With `shared` they all pay one recipient, so every transaction after
    /// the first conflicts with the earlier writes.
    fn run_transfers(
        n: u8,
        parallel: bool,
        shared: bool,
        sync: bool,
    ) -> Result<crate::BlockOutcome, ExecError> {
        run_transfers_from(n, parallel, shared, sync, false, &[], None)
    }

    /// [`run_transfers`]; with `one_sender` every transaction comes from one sender, nonces 0..n.
    /// Recipient `i` runs `codes[i]` when there is one; a `shared` recipient runs `codes[0]` and
    /// is called without value.
    /// `wide` is the true balance of recipient `0xa0`, held in the wide-balance list.
    fn run_transfers_from(
        n: u8,
        parallel: bool,
        shared: bool,
        sync: bool,
        one_sender: bool,
        codes: &[&'static [u8]],
        wide: Option<WideBalance>,
    ) -> Result<crate::BlockOutcome, ExecError> {
        let spec = xone_chainspec::EthereumNetwork::Mainnet
            .spec()
            .expect("mainnet spec");
        let coinbase = Address::repeat_byte(0xcb);
        WORKER_READS.store(0, Ordering::Relaxed);
        let mut mem = Mem {
            sync,
            caller: Some(std::thread::current().id()),
            ..Mem::default()
        };
        for (i, c) in codes.iter().enumerate() {
            let code = Bytes::from_static(c);
            let h = alloy_primitives::keccak256(&code);
            mem.codes.insert(h, code);
            mem.accounts.insert(
                Address::with_last_byte(0xa0 + u8::try_from(i).expect("few codes")),
                Account {
                    nonce: 1,
                    code_hash: h,
                    ..Account::default()
                },
            );
        }
        if let Some(w) = wide {
            let a = Address::with_last_byte(0xa0);
            mem.accounts.insert(
                a,
                Account {
                    balance: w.clone(),
                    ..Account::default()
                },
            );
            mem.wide.push((a, w));
        }
        let mut raws = Vec::new();
        let mut senders = Vec::new();
        for i in 0..n {
            let from = Address::with_last_byte(if one_sender { 0x10 } else { 0x10 + i });
            mem.accounts.insert(
                from,
                Account {
                    balance: WideBalance::from(U256::from(10u128.pow(18))),
                    ..Account::default()
                },
            );
            let tx = crate::tx::Tx {
                ty: 1,
                chain_id: Some(spec.chain_id),
                nonce: if one_sender { u64::from(i) } else { 0 },
                gas_price: U256::from(1_000_000_000u64),
                priority_fee: None,
                gas: if codes.is_empty() { 21_000 } else { 100_000 },
                to: Some(Address::with_last_byte(if shared {
                    0xa0
                } else {
                    0xa0 + i
                })),
                // a shared contract is called without value, so its slots are the only conflict
                value: if shared && !codes.is_empty() {
                    U256::ZERO
                } else {
                    U256::from(1_000u64 + u64::from(i))
                },
                // a call with data is not a plain transfer
                data: if codes.get(usize::from(i)).is_some() {
                    Bytes::from_static(&[0])
                } else {
                    Bytes::new()
                },
                access_list: vec![],
                from,
                blob_fee_cap: None,
                blob_hashes: vec![],
                authorizations: vec![],
                authorities: vec![],
                frame: None,
            };
            raws.push(tx.unsigned_raw());
            senders.push(from);
        }
        let parent = Header {
            number: 12_499_999,
            gas_limit: 15_000_000,
            timestamp: 1_620_000_000,
            difficulty: U256::from(1u64 << 40),
            ..Header::default()
        };
        let header = Header {
            number: 12_500_000,
            gas_limit: 15_000_000,
            timestamp: 1_620_000_013,
            difficulty: U256::from(1u64 << 40),
            coinbase,
            parent_hash: parent.hash(),
            ..Header::default()
        };
        let body = crate::Body {
            transactions: raws,
            uncles: vec![],
            withdrawals: None,
        };
        set_enabled(parallel);
        let out = crate::execute_simulated(
            &spec,
            &mem,
            &header,
            coinbase,
            &body,
            &senders,
            &parent,
            &mem,
            crate::SimFlags::default(),
        );
        set_enabled(false);
        out
    }

    fn same(a: &crate::BlockOutcome, b: &crate::BlockOutcome) {
        assert_eq!(a.gas_used, b.gas_used);
        assert_eq!(a.receipt_encodings, b.receipt_encodings);
        assert_eq!(a.state_root, b.state_root);
        assert_eq!(a.diff, b.diff);
    }

    /// A Prague block of plain transactions: A deploys a contract, then B calls it (`delegate`:
    /// B sets a code delegation to it instead, and C calls the delegator). The later transaction
    /// reads the account the earlier one wrote, so it is re-speculated on the committed state,
    /// whose code store is the parent's. It used to fail with "code is not in the code store".
    fn run_same_block_code(parallel: bool, delegate: bool) -> crate::BlockOutcome {
        let mut spec = xone_chainspec::EthereumNetwork::Sepolia
            .spec()
            .expect("sepolia spec");
        spec.prague = xone_chainspec::ForkBlock::At(0);
        let mut mem = Mem {
            sync: true,
            ..Mem::default()
        };
        // initcode returning `[0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]`
        let runtime = [0x60u8, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        let mut init = vec![0x69u8];
        init.extend_from_slice(&runtime);
        init.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x0a, 0x60, 0x16, 0xf3]);
        let deployer = Address::with_last_byte(1);
        let deployed = deployer.create(0);
        let auth = (0u8..)
            .map(|k| crate::tx::Auth {
                chain_id: U256::from(spec.chain_id),
                address: deployed,
                nonce: 0,
                y: 0,
                r: U256::from(k) + U256::from(2),
                s: U256::from(1),
            })
            .find(|a| crate::tx::recover_authority(a).is_some())
            .expect("a recoverable signature");
        let authority = crate::tx::recover_authority(&auth).expect("recovered");
        let call = |i: u8, to: Address| crate::tx::Tx {
            ty: if delegate && i == 1 { 4 } else { 2 },
            chain_id: Some(spec.chain_id),
            nonce: 0,
            gas_price: U256::from(2_000_000_000u64),
            priority_fee: Some(U256::from(1)),
            gas: 1_000_000,
            to: Some(to),
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: vec![],
            from: Address::with_last_byte(i + 1),
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            authorities: vec![],
            frame: None,
        };
        let mut txs = vec![call(0, deployer)];
        txs[0].to = None;
        txs[0].data = Bytes::from(init);
        if delegate {
            let mut set = call(1, Address::with_last_byte(0x77));
            set.authorizations = vec![auth];
            set.authorities = vec![Some(authority)];
            txs.push(set);
            txs.push(call(2, authority));
        } else {
            txs.push(call(1, deployed));
        }
        for t in &txs {
            mem.accounts.insert(
                t.from,
                Account {
                    balance: WideBalance::from(U256::from(10u128.pow(21))),
                    ..Account::default()
                },
            );
        }
        // the Prague request queues, as a bare STOP
        let stop = Bytes::from_static(&[0]);
        let stop_hash = alloy_primitives::keccak256(&stop);
        mem.codes.insert(stop_hash, stop);
        for q in [
            alloy_primitives::address!("00000961ef480eb55e80d19ad83579a64c007002"),
            alloy_primitives::address!("0000bbddc7ce488642fb579f8b00f3a590007251"),
        ] {
            mem.accounts.insert(
                q,
                Account {
                    nonce: 1,
                    code_hash: stop_hash,
                    ..Account::default()
                },
            );
        }
        let parent = Header {
            number: 8_000_000,
            timestamp: 1_760_000_000,
            gas_limit: 30_000_000,
            gas_used: 15_000_000,
            base_fee: Some(U256::from(1_000_000_000u64)),
            layout: xone_primitives::HeaderLayout::Ethereum,
            withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
            ..Header::default()
        };
        let header = Header {
            number: parent.number + 1,
            parent_hash: parent.hash(),
            timestamp: parent.timestamp + 12,
            gas_limit: 30_000_000,
            base_fee: parent.base_fee,
            coinbase: Address::repeat_byte(0xcb),
            layout: xone_primitives::HeaderLayout::Ethereum,
            withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
            ..Header::default()
        };
        let body = crate::Body {
            transactions: txs.iter().map(crate::tx::Tx::unsigned_raw).collect(),
            uncles: vec![],
            withdrawals: Some(vec![]),
        };
        let senders: Vec<Address> = txs.iter().map(|t| t.from).collect();
        set_enabled(parallel);
        let out = crate::execute_simulated(
            &spec,
            &mem,
            &header,
            header.coinbase,
            &body,
            &senders,
            &parent,
            &mem,
            crate::SimFlags::default(),
        );
        set_enabled(false);
        out.expect("block runs")
    }

    #[test]
    fn a_call_to_code_deployed_or_delegated_in_the_same_block_matches_serial() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        for delegate in [false, true] {
            RESPECULATED.with(|c| c.set(0));
            let serial = run_same_block_code(false, delegate);
            let parallel = run_same_block_code(true, delegate);
            same(&serial, &parallel);
            assert!(RESPECULATED.with(|c| c.get()) > 0, "delegate={delegate}");
        }
    }

    #[test]
    fn retry_budget_fallback_runs_serial_on_clean_state() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        // 8 calls to one counter: the fifth retry is at transaction 5, after 0..4 were validated, so the
        // parallel path gives up. Before the serial-fallback fix the serial loop then ran on an overlay that already
        // held transactions 0..4 and refused the block with a nonce error.
        let run = |p| run_transfers_from(8, p, true, false, false, &[BUMP], None);
        let serial = run(false).expect("serial");
        let parallel = run(true).expect("parallel falls back to serial");
        same(&serial, &parallel);
        assert_eq!(serial.receipts.len(), 8);
        assert_eq!(serial.tx_times.len(), serial.receipts.len());
    }

    #[test]
    fn parallel_path_matches_serial_within_the_retry_budget() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        // 4 transfers to one recipient: rebased, so the parallel result is used.
        let serial = run_transfers(4, false, true, false).expect("serial");
        let parallel = run_transfers(4, true, true, false).expect("parallel");
        same(&serial, &parallel);
        // the parallel block still reports a time per transaction (`--debug.logslowblock.tx`)
        assert_eq!(parallel.tx_times.len(), parallel.receipts.len());
        assert_eq!(parallel.receipts.len(), 4);
    }

    #[test]
    fn shared_view_and_proxy_match_serial() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        // the workers read a `Sync` view directly, or the proxy thread when there is none.
        for shared in [true, false] {
            let serial = run_transfers(4, false, shared, false).expect("serial");
            for sync in [true, false] {
                let parallel = run_transfers(4, true, shared, sync).expect("parallel");
                // A `Sync` view is read by the workers; otherwise only the serve thread reads it.
                assert_eq!(WORKER_READS.load(Ordering::Relaxed) > 0, sync);
                same(&serial, &parallel);
                assert_eq!(serial.receipts.len(), parallel.receipts.len());
            }
        }
    }

    #[test]
    fn idle_workers_keep_a_result_that_does_not_depend_on_the_conflict() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        // tx0 credits 0xa0; tx1 and tx2 read the balance of 0xa0 and write nothing shared, so
        // both conflict with tx0 and not with each other. The committer re-runs tx1 only: the
        // idle worker's result for tx2 is kept.
        const READ: &[u8] = &[0x60, 0xa0, 0x31, 0x50, 0x00];
        let run = |p| run_transfers_from(3, p, false, true, false, &[&[0x00], READ, READ], None);
        let serial = run(false).expect("serial");
        RESPECULATED.with(|c| c.set(0));
        IDLE_BATCHES.with(|c| c.set(0));
        let parallel = run(true).expect("parallel");
        assert_eq!(IDLE_BATCHES.with(|c| c.get()), 1);
        assert_eq!(RESPECULATED.with(|c| c.get()), 1);
        same(&serial, &parallel);
        assert_eq!(serial.receipts, parallel.receipts);
    }

    #[test]
    fn idle_workers_skip_a_chain_that_depends_on_the_conflict() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        // 4 calls to one counter: each depends on the one before, so a batch result would be
        // thrown away. No batch runs, and the committer re-runs the 3 as before.
        let run = |p| run_transfers_from(4, p, true, true, false, &[BUMP], None);
        let serial = run(false).expect("serial");
        RESPECULATED.with(|c| c.set(0));
        IDLE_BATCHES.with(|c| c.set(0));
        let parallel = run(true).expect("parallel");
        assert_eq!(IDLE_BATCHES.with(|c| c.get()), 0);
        assert_eq!(RESPECULATED.with(|c| c.get()), 3);
        same(&serial, &parallel);
        assert_eq!(serial.receipts, parallel.receipts);
    }

    #[test]
    fn a_hot_recipient_is_rebased_not_re_executed() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        // 8 transfers to one account without code: each later one is rebased on the committed
        // balance. Re-executing them would exhaust the retry budget and run the block serially.
        let serial = run_transfers(8, false, true, false).expect("serial");
        RESPECULATED.with(|c| c.set(0));
        let parallel = run_transfers(8, true, true, false).expect("parallel");
        assert_eq!(RESPECULATED.with(|c| c.get()), 0);
        same(&serial, &parallel);
        let got = parallel.diff.accounts[&Address::with_last_byte(0xa0)]
            .clone()
            .expect("credited")
            .balance;
        assert_eq!(
            got,
            WideBalance::from(U256::from((1000..1008).sum::<u64>()))
        );
    }

    #[test]
    fn coinbase_fees_do_not_conflict_and_match_serial() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        // 32 transfers all paying the coinbase, which used to exhaust the retry budget.
        let serial = run_transfers(32, false, false, false).expect("serial");
        let parallel = run_transfers(32, true, false, false).expect("parallel");
        same(&serial, &parallel);
    }

    #[test]
    fn a_sender_nonce_chain_across_chunks_matches_serial() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        // Repeated senders must go directly to serial execution because later nonces depend on
        // earlier transactions in the block.
        for count in 16..=32 {
            let serial =
                run_transfers_from(count, false, false, false, true, &[], None).expect("serial");
            assert_eq!(serial.receipts.len(), usize::from(count));
            for sync in [false, true] {
                let parallel = run_transfers_from(count, true, false, sync, true, &[], None)
                    .unwrap_or_else(|err| {
                        panic!("parallel: {count} transfers, sync={sync}: {err}")
                    });
                same(&serial, &parallel);
                if sync {
                    assert_eq!(WORKER_READS.load(Ordering::Relaxed), 0);
                }
            }
        }
    }

    /// `eth_simulateV1` reads the return data, the halt text and the gas spent
    /// before refunds of each call from the outcome; the parallel path must fill them too.
    #[test]
    fn parallel_path_keeps_outputs_halts_and_max_used() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        // `PUSH1 0x2a PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN`, and `INVALID`
        const RET: &[u8] = &[0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
        const HALT: &[u8] = &[0xfe];
        let serial = run_transfers_from(3, false, false, false, false, &[RET, HALT, RET], None)
            .expect("serial");
        let parallel = run_transfers_from(3, true, false, false, false, &[RET, HALT, RET], None)
            .expect("parallel");
        same(&serial, &parallel);
        assert_eq!(
            serial.outputs[0],
            Bytes::from(U256::from(0x2a).to_be_bytes_vec())
        );
        assert!(serial.halts[1].is_some());
        assert_eq!(serial.outputs, parallel.outputs);
        assert_eq!(serial.halts, parallel.halts);
        assert_eq!(serial.max_used, parallel.max_used);
    }

    /// Slot 0 += 1, then LOG1(topic 0x2a, data = the new value): with a shared recipient every
    /// transaction reads and writes one slot, and the logs carry the order.
    const BUMP: &[u8] = &[
        0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x80, 0x60, 0x00, 0x55, 0x60, 0x00, 0x52, 0x60, 0x2a,
        0x60, 0x20, 0x60, 0x00, 0xa1, 0x00,
    ];

    #[test]
    fn same_slot_and_logs_match_serial() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        // 3 calls to one counter: each later one conflicts on slot 0 (within the retry budget).
        let run = |p| run_transfers_from(3, p, true, true, false, &[BUMP], None).expect("block");
        let (serial, parallel) = (run(false), run(true));
        same(&serial, &parallel);
        assert_eq!(serial.receipts, parallel.receipts);
        assert_eq!(serial.bloom, parallel.bloom);
        let slot = (Address::with_last_byte(0xa0), B256::ZERO);
        assert_eq!(parallel.diff.storage.get(&slot), Some(&U256::from(3u8)));
        assert!(parallel.receipts.iter().all(|r| r.logs.len() == 1));
    }

    /// Two block runs per case: 64 by default, `PROPTEST_CASES=1000` for the full sweep.
    #[allow(
        clippy::disallowed_methods,
        reason = "test knob: the case count of the P3 sweep"
    )]
    fn p3_cases() -> u32 {
        std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|c| c.parse().ok())
            .unwrap_or(64)
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(p3_cases()))]

        /// Property P3 of the wide-balance audit: for any batch (conflicting recipient, one sender,
        /// called code that returns, halts, or bumps one slot and logs it, a wide recipient, shared
        /// view or proxy) the parallel path gives the serial receipts, logs, diff, outputs, halts
        /// and gas.
        #[test]
        fn parallel_equals_serial(
            n in 1u8..=12,
            shared in proptest::prelude::any::<bool>(),
            sync in proptest::prelude::any::<bool>(),
            one_sender in proptest::prelude::any::<bool>(),
            code in proptest::collection::vec(0u8..4, 0..=4),
            wide in proptest::option::of(1u8..=255),
        ) {
            // `PUSH1 0x2a PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN`, `INVALID`, `STOP`
            const RET: &[u8] = &[0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
            const HALT: &[u8] = &[0xfe];
            const STOP: &[u8] = &[0x00];
            let codes: Vec<&'static [u8]> =
                code.iter().map(|c| [RET, HALT, STOP, BUMP][usize::from(*c)]).collect();
            // 2^256 * high + 5: the recipient 0xa0 holds a wide balance
            let wide = wide.map(|h| {
                let mut b = vec![h];
                b.extend_from_slice(&U256::from(5u8).to_be_bytes::<32>());
                WideBalance::from_be_bytes(&b)
            });
            let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
            let run = |p| run_transfers_from(n, p, shared, sync, one_sender, &codes, wide.clone());
            let (serial, parallel) = (run(false), run(true));
            proptest::prop_assert_eq!(serial.is_ok(), parallel.is_ok());
            if let (Ok(serial), Ok(parallel)) = (serial, parallel) {
                same(&serial, &parallel);
                proptest::prop_assert_eq!(&serial.receipts, &parallel.receipts);
                proptest::prop_assert_eq!(&serial.outputs, &parallel.outputs);
                proptest::prop_assert_eq!(&serial.halts, &parallel.halts);
                proptest::prop_assert_eq!(&serial.max_used, &parallel.max_used);
                proptest::prop_assert_eq!(serial.bloom, parallel.bloom);
                proptest::prop_assert_eq!(serial.receipt_root, parallel.receipt_root);
            }
        }
    }

    #[test]
    fn a_re_speculation_reads_the_committed_wide_balance() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        // 4 transfers to one wide recipient (2^256 + 5); each later one conflicts
        // and is re-speculated on the committed state, which must not reuse the parent's true value.
        let mut b = vec![1u8];
        b.extend_from_slice(&[0u8; 31]);
        b.push(5);
        let w = WideBalance::from_be_bytes(&b);
        assert!(w.is_wide());
        let serial =
            run_transfers_from(4, false, true, false, false, &[], Some(w.clone())).unwrap();
        RESPECULATED.with(|c| c.set(0));
        let parallel =
            run_transfers_from(4, true, true, false, false, &[], Some(w.clone())).unwrap();
        // a wide recipient that stays wide is rebased, not re-executed
        assert_eq!(RESPECULATED.with(|c| c.get()), 0);
        same(&serial, &parallel);
        let got = serial.diff.accounts[&Address::with_last_byte(0xa0)]
            .clone()
            .unwrap()
            .balance;
        assert_eq!(
            got,
            w.checked_add(U256::from(1000 + 1001 + 1002 + 1003))
                .unwrap()
        );
    }

    #[test]
    fn a_rebase_that_crosses_2_pow_256_matches_serial() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        // 4 transfers to a recipient 2000 below 2^256: the third sum crosses into the wide range.
        // A crossing recipient is re-executed, never rebased, and the result equals serial.
        let w = WideBalance::from(U256::MAX - U256::from(2000u64));
        let serial =
            run_transfers_from(4, false, true, false, false, &[], Some(w.clone())).unwrap();
        let parallel = run_transfers_from(4, true, true, false, false, &[], Some(w)).unwrap();
        same(&serial, &parallel);
        assert!(serial.diff.accounts[&Address::with_last_byte(0xa0)]
            .as_ref()
            .unwrap()
            .balance
            .is_wide());
    }

    #[test]
    fn held_back_fee_is_credited_on_the_latest_balance() {
        let who = Address::repeat_byte(0xcb);
        let mut st = blank_spec(BTreeSet::new(), BTreeSet::new());
        st.fee = Some((who, U256::from(7u64)));
        let mut latest = BTreeMap::new();
        latest.insert(
            who,
            Some(Account {
                balance: WideBalance::from(U256::from(5u64)),
                ..Account::default()
            }),
        );
        assert!(credit_fee(&mut st, &latest, &Mem::default(), true));
        let got = st.diff.accounts[&who].clone().expect("credited");
        assert_eq!(got.balance, WideBalance::from(U256::from(12u64)));
        assert!(st.writes_accounts.contains(&who));
        // a zero credit that would delete an empty author goes to the serial loop
        let mut z = blank_spec(BTreeSet::new(), BTreeSet::new());
        z.fee = Some((who, U256::ZERO));
        let mut empty = BTreeMap::new();
        empty.insert(who, Some(Account::default()));
        assert!(!credit_fee(&mut z, &empty, &Mem::default(), true));
    }

    /// `PUSH1 0 SLOAD PUSH1 1 ADD PUSH1 0 SSTORE CALLER CALLER SSTORE STOP`: a shared counter in
    /// slot 0 (each call reads the previous one's write) and a slot of the caller's own.
    const COUNTER: &[u8] = &[
        0x60, 0x00, 0x54, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, 0x33, 0x33, 0x55, 0x00,
    ];

    #[derive(Clone, Copy)]
    enum Shape {
        /// distinct senders to distinct new accounts
        Independent,
        /// one sender, nonces 0..n
        NonceChain,
        /// four senders in turn, each paying the next: nonce chains and a recipient that is a sender
        RoundRobin,
        /// every transaction increments one shared slot
        Counter,
        /// counter calls interleaved with transfers to the next caller
        Mixed,
    }

    fn who(i: usize) -> Address {
        Address::from_word(B256::from(U256::from(0x1000 + i)))
    }

    /// Sender and recipient of transaction `i` of a block of `n`.
    fn endpoints(shape: Shape, n: usize, i: usize, counter: Address) -> (Address, Address) {
        match shape {
            Shape::Independent => (who(i), who(1000 + i)),
            Shape::NonceChain => (who(0), who(n + i)),
            Shape::RoundRobin => (who(i % 4), who((i + 1) % 4)),
            Shape::Counter => (who(i), counter),
            Shape::Mixed if i.is_multiple_of(2) => (who(i), counter),
            Shape::Mixed => (who(i), who(i + 1)),
        }
    }

    /// An Amsterdam block (Sepolia rules, Amsterdam from genesis) of `n` transactions of `shape`.
    fn amsterdam_block(
        shape: Shape,
        n: usize,
    ) -> (ChainSpec, Mem, Header, Header, crate::Body, Vec<Address>) {
        let mut spec = xone_chainspec::EthereumNetwork::Sepolia
            .spec()
            .expect("sepolia spec");
        spec.amsterdam = xone_chainspec::ForkBlock::At(0);
        let counter = Address::repeat_byte(0xc7);
        let mut mem = Mem {
            sync: true,
            ..Mem::default()
        };
        let code = Bytes::from_static(COUNTER);
        let h = alloy_primitives::keccak256(&code);
        mem.codes.insert(h, code);
        mem.accounts.insert(
            counter,
            Account {
                nonce: 1,
                code_hash: h,
                ..Account::default()
            },
        );
        mem.slots.insert((counter, B256::ZERO), U256::from(5u64));
        for i in 0..n {
            mem.accounts.insert(
                who(i),
                Account {
                    balance: WideBalance::from(U256::from(10u128.pow(21))),
                    ..Account::default()
                },
            );
        }
        let mut nonces = BTreeMap::new();
        let txs: Vec<crate::tx::Tx> = (0..n)
            .map(|i| {
                let (from, to) = endpoints(shape, n, i, counter);
                let nonce = nonces.entry(from).or_insert(0u64);
                *nonce += 1;
                crate::tx::Tx {
                    ty: 2,
                    chain_id: Some(spec.chain_id),
                    nonce: *nonce - 1,
                    gas_price: U256::from(2_000_000_000u64),
                    priority_fee: Some(U256::from(1)),
                    gas: 1_000_000,
                    to: Some(to),
                    value: U256::from(1_000u64 + u64::try_from(i).unwrap()),
                    data: Bytes::new(),
                    access_list: vec![],
                    from,
                    blob_fee_cap: None,
                    blob_hashes: vec![],
                    authorizations: vec![],
                    authorities: vec![],
                    frame: None,
                }
            })
            .collect();
        let parent = Header {
            number: 6_000_000,
            timestamp: 1_677_557_088 + 86_400 - 12,
            gas_limit: 30_000_000,
            gas_used: 15_000_000,
            base_fee: Some(U256::from(1_000_000_000u64)),
            layout: xone_primitives::HeaderLayout::Ethereum,
            withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
            ..Header::default()
        };
        let header = Header {
            number: parent.number + 1,
            parent_hash: parent.hash(),
            timestamp: parent.timestamp + 12,
            gas_limit: 30_000_000,
            base_fee: parent.base_fee,
            coinbase: Address::repeat_byte(0xcb),
            layout: xone_primitives::HeaderLayout::Ethereum,
            withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
            ..Header::default()
        };
        let body = crate::Body {
            transactions: txs.iter().map(crate::tx::Tx::unsigned_raw).collect(),
            uncles: vec![],
            withdrawals: Some(vec![]),
        };
        let senders = txs.iter().map(|t| t.from).collect();
        (spec, mem, header, parent, body, senders)
    }

    fn run_amsterdam(
        b: &(ChainSpec, Mem, Header, Header, crate::Body, Vec<Address>),
        header: &Header,
        parallel: bool,
    ) -> crate::BlockOutcome {
        let (spec, mem, _, parent, body, senders) = b;
        set_enabled(parallel);
        let out = crate::execute_simulated(
            spec,
            mem,
            header,
            header.coinbase,
            body,
            senders,
            parent,
            mem,
            crate::SimFlags {
                disable_base_fee: false,
                ..crate::SimFlags::default()
            },
        );
        set_enabled(false);
        out.expect("block runs")
    }

    /// `BlockOutcome::gas_dims` is the two EIP-8037 counters under Amsterdam, `gas_used` is their
    /// maximum, and there is none before Amsterdam. Both dimensions are used by these blocks:
    /// the slot writes and the new accounts cost state gas next to their execution gas.
    #[test]
    fn gas_dims_are_the_two_amsterdam_counters_and_none_before() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        let counter = amsterdam_block(Shape::Counter, 4);
        let out = run_amsterdam(&counter, &counter.2, false);
        assert!(out.gas_used > 0);
        let (exec, state) = out.gas_dims.expect("Amsterdam counters");
        assert!(exec > 0 && state > 0);
        assert_eq!(exec.max(state), out.gas_used);
        let new_accounts = amsterdam_block(Shape::Independent, 4);
        let out = run_amsterdam(&new_accounts, &new_accounts.2, false);
        let (exec, state) = out.gas_dims.expect("Amsterdam counters");
        assert!(exec > 0 && state > 0);
        assert_eq!(exec.max(state), out.gas_used);
        // no list is offered here, so the parallel switch still runs the serial loop; the list
        // path is compared in `bal_scheduled_matches_serial_on_every_shape`
        let par = run_amsterdam(&new_accounts, &new_accounts.2, true);
        assert_eq!(par.gas_dims, out.gas_dims);
        let mut before = amsterdam_block(Shape::Counter, 4);
        // the block's time is before Sepolia's `amsterdamTime`: only the row turned Amsterdam on
        before.0.amsterdam = xone_chainspec::ForkBlock::Never;
        let out = run_amsterdam(&before, &before.2, false);
        assert!(out.gas_used > 0);
        assert_eq!(out.gas_dims, None);
    }

    /// every shape, conflicting ones included, run by the list gives the serial result
    /// (diff, receipts, gas, list hash), and the list path did run.
    #[test]
    fn bal_scheduled_matches_serial_on_every_shape() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        for shape in [
            Shape::Independent,
            Shape::NonceChain,
            Shape::RoundRobin,
            Shape::Counter,
            Shape::Mixed,
        ] {
            let b = amsterdam_block(shape, 24);
            let serial = run_amsterdam(&b, &b.2, false);
            let raw = serial.bal.clone().expect("an Amsterdam list");
            let mut header = b.2.clone();
            header.block_access_list_hash = serial.bal_hash;
            assert!(crate::offer_hint(&header, &raw));
            let before = bal_blocks();
            let par = run_amsterdam(&b, &header, true);
            assert_eq!(bal_blocks(), before + 1, "the list path ran");
            same(&serial, &par);
            assert_eq!(serial.bal_hash, par.bal_hash);
            // the list path sums the two counters per transaction (`BalDone::{regular,state}`)
            assert!(serial.gas_dims.is_some());
            assert_eq!(serial.gas_dims, par.gas_dims);
            assert_eq!(serial.receipts.len(), 24);
            assert!(serial.receipts.iter().all(|r| r.success));
        }
        // the counter ends at 5 + 24 (each call read the one before it)
        let b = amsterdam_block(Shape::Counter, 24);
        let out = run_amsterdam(&b, &b.2, false);
        let c = Address::repeat_byte(0xc7);
        assert_eq!(out.diff.storage[&(c, B256::ZERO)], U256::from(29u64));
    }

    /// Amsterdam by timestamp (`amsterdamTime`), no list offered: the block runs
    /// serially, with its gas and list hash, not the pre-Amsterdam parallel path.
    #[test]
    fn timestamp_amsterdam_without_a_list_runs_serially() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        let mut b = amsterdam_block(Shape::Independent, 6);
        b.0.amsterdam = xone_chainspec::ForkBlock::Never;
        let forks = &mut b
            .0
            .eip7910
            .as_mut()
            .expect("sepolia has time forks")
            .time_forks;
        forks.retain(|(_, n)| n != "amsterdam");
        forks.push((0, "amsterdam".to_owned()));
        assert!(b.0.is_amsterdam_at(b.2.number, b.2.timestamp));
        let serial = run_amsterdam(&b, &b.2, false);
        assert!(serial.gas_used > 0);
        let par = run_amsterdam(&b, &b.2, true);
        same(&serial, &par);
        assert_eq!(serial.bal_hash, par.bal_hash);
    }

    /// Makes the block the Bogota fork block, whose start bumps the nonce of `bumped` (EIP-8253).
    fn bump_at_block_start(
        spec: &mut ChainSpec,
        header: &Header,
        parent: &Header,
        bumped: Address,
    ) {
        spec.zero_nonce_storage_accounts = vec![bumped];
        let at = header.timestamp;
        let forks = &mut spec
            .eip7910
            .as_mut()
            .expect("sepolia has time forks")
            .time_forks;
        forks.retain(|(_, n)| n != "bogota");
        forks.push((at, "bogota".to_owned()));
        assert!(spec.is_bogota_fork_block(parent.timestamp, at));
        assert!(!spec.is_amsterdam_at(header.number, at));
    }

    /// a block-start write (here the EIP-8253 nonce bump of the Bogota fork block)
    /// is seen by the transactions of the parallel path: a transfer to a bumped account keeps
    /// its nonce one, as the serial loop does.
    #[test]
    fn block_start_writes_are_seen_by_the_parallel_path() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        let mut b = amsterdam_block(Shape::Independent, 4);
        b.0.amsterdam = xone_chainspec::ForkBlock::Never;
        let bumped = who(1000);
        bump_at_block_start(&mut b.0, &b.2, &b.3, bumped);
        let serial = run_amsterdam(&b, &b.2, false);
        assert_eq!(
            serial.diff.accounts[&bumped].as_ref().map(|a| a.nonce),
            Some(1)
        );
        let par = run_amsterdam(&b, &b.2, true);
        same(&serial, &par);
    }

    const SHAPES: [Shape; 5] = [
        Shape::Independent,
        Shape::NonceChain,
        Shape::RoundRobin,
        Shape::Counter,
        Shape::Mixed,
    ];

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(p3_cases()))]

        /// Property P3 on a Sepolia block (pre-Amsterdam parallel path): any shape, with a
        /// block-start write to the recipient of one transaction (the Bogota nonce bump)
        /// and a pre-Byzantium fork drawn alongside, gives the serial
        /// result.
        #[test]
        fn parallel_equals_serial_with_block_start_ops_and_forks(
            shape in 0usize..SHAPES.len(),
            n in 2usize..=12,
            bump in proptest::option::of(0usize..12),
            pre_byzantium in proptest::prelude::any::<bool>(),
            ts_amsterdam in proptest::option::of(0usize..5),
        ) {
            let shape = SHAPES[shape];
            let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
            let mut b = amsterdam_block(shape, n);
            b.0.amsterdam = xone_chainspec::ForkBlock::Never;
            if pre_byzantium {
                b.0.byzantium = xone_chainspec::ForkBlock::At(b.2.number + 1);
            }
            // Amsterdam by time (`amsterdamTime`), no list offered, at the block's time
            // or just/far beside it; the block number is nowhere near its timestamp
            let activation = ts_amsterdam.map(|k| {
                let d = [-1i64, 0, 1, -1_000_000, 1_000_000][k];
                b.2.timestamp.saturating_add_signed(d)
            });
            if let Some(at) = activation {
                let forks = &mut b.0.eip7910.as_mut().expect("sepolia has time forks").time_forks;
                forks.retain(|(_, n)| n != "amsterdam");
                forks.push((at, "amsterdam".to_owned()));
            }
            // a block-start bump is a pre-Amsterdam rule
            if let Some(k) = bump.filter(|_| activation.is_none()) {
                let (_, to) = endpoints(shape, n, k % n, Address::repeat_byte(0xc7));
                // a bumped sender would fail its own nonce check in both runs: not a comparison
                if (0..n).all(|i| endpoints(shape, n, i, Address::repeat_byte(0xc7)).0 != to) {
                    bump_at_block_start(&mut b.0, &b.2, &b.3, to);
                }
            }
            let serial = run_amsterdam(&b, &b.2, false);
            let before = speculative_blocks();
            let par = run_amsterdam(&b, &b.2, true);
            // the parallel path runs exactly while the block's time is below the activation
            // (independent senders and recipients, so nothing else sends the block to serial)
            if matches!(shape, Shape::Independent) && !pre_byzantium {
                let taken = speculative_blocks() > before;
                proptest::prop_assert_eq!(taken, activation.is_none_or(|at| b.2.timestamp < at));
            }
            same(&serial, &par);
            proptest::prop_assert_eq!(&serial.receipts, &par.receipts);
            proptest::prop_assert_eq!(serial.receipt_root, par.receipt_root);
            proptest::prop_assert_eq!(serial.bal_hash, par.bal_hash);
        }
    }

    /// The Amsterdam time boundary, every offset, every run (the property above reaches `d = 0`
    /// only in about 1% of its cases): the parallel path runs exactly while the block's time is
    /// below the activation.
    #[test]
    fn amsterdam_time_boundary_picks_the_path() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        for d in [-1i64, 0, 1, -1_000_000, 1_000_000] {
            let mut b = amsterdam_block(Shape::Independent, 6);
            b.0.amsterdam = xone_chainspec::ForkBlock::Never;
            let at = b.2.timestamp.saturating_add_signed(d);
            let forks = &mut b
                .0
                .eip7910
                .as_mut()
                .expect("sepolia has time forks")
                .time_forks;
            forks.retain(|(_, n)| n != "amsterdam");
            forks.push((at, "amsterdam".to_owned()));
            let serial = run_amsterdam(&b, &b.2, false);
            let before = speculative_blocks();
            let par = run_amsterdam(&b, &b.2, true);
            assert_eq!(speculative_blocks() > before, b.2.timestamp < at, "d = {d}");
            same(&serial, &par);
            assert_eq!(serial.bal_hash, par.bal_hash);
        }
    }

    /// a pre-Byzantium block runs serially, so its receipts carry the intermediate
    /// state root as the serial loop writes it.
    #[test]
    fn pre_byzantium_block_keeps_its_receipt_roots() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        let mut b = amsterdam_block(Shape::Independent, 4);
        b.0.amsterdam = xone_chainspec::ForkBlock::Never;
        b.0.byzantium = xone_chainspec::ForkBlock::At(b.2.number + 1);
        let serial = run_amsterdam(&b, &b.2, false);
        assert!(serial.receipts.iter().all(|r| r.post_state.is_some()));
        let par = run_amsterdam(&b, &b.2, true);
        same(&serial, &par);
    }

    /// a list that hashes to the header but is not what the block does (a changed balance,
    /// a dropped change, an extra change) or no list at all: the block runs serially and gives the
    /// serial result; the list hash of the run is the true one.
    #[test]
    fn inconsistent_or_missing_bal_falls_back_to_serial() {
        let _g = FLAG.lock().unwrap_or_else(|e| e.into_inner());
        let b = amsterdam_block(Shape::Mixed, 12);
        let serial = run_amsterdam(&b, &b.2, false);
        let raw = serial.bal.clone().expect("an Amsterdam list");
        let good = Bal::decode(&raw).expect("decodes");
        let (target, _) = good
            .iter()
            .find(|(a, _)| *a == who(3))
            .expect("sender 3 is listed");
        let mut wrong_balance = Bal::decode(&raw).expect("decodes");
        wrong_balance.balance(4, target, U256::from(7u64));
        let mut extra = Bal::decode(&raw).expect("decodes");
        extra.nonce(2, Address::repeat_byte(0xee), 9);
        let mut extra_slot = Bal::decode(&raw).expect("decodes");
        extra_slot.storage_write(
            1,
            Address::repeat_byte(0xc7),
            B256::with_last_byte(9),
            B256::with_last_byte(1),
        );
        let mut missing = Bal::default();
        for (a, x) in good.iter() {
            missing.read(a);
            for k in x.reads.iter() {
                missing.storage_read(a, *k);
            }
            // drop every change of transaction 0 (index 1)
            for (i, v) in x.balance.iter().filter(|(i, _)| **i != 1) {
                missing.balance(*i, a, *v);
            }
            for (i, v) in x.nonce.iter().filter(|(i, _)| **i != 1) {
                missing.nonce(*i, a, *v);
            }
            for (k, w) in &x.writes {
                for (i, v) in w.iter().filter(|(i, _)| **i != 1) {
                    missing.storage_write(*i, a, *k, B256::from(v.to_be_bytes::<32>()));
                }
            }
        }
        for bad in [wrong_balance, extra, extra_slot, missing] {
            assert_ne!(bad.hash(), good.hash());
            let mut header = b.2.clone();
            header.block_access_list_hash = Some(bad.hash());
            assert!(crate::offer_hint(&header, &bad.encode()));
            let before = bal_blocks();
            let par = run_amsterdam(&b, &header, true);
            assert_eq!(bal_blocks(), before, "fell back");
            same(&serial, &par);
            assert_eq!(par.bal_hash, serial.bal_hash, "the list of what ran");
        }
        // a committed hash but no list offered: serial, same result
        let mut header = b.2.clone();
        header.block_access_list_hash = serial.bal_hash;
        let before = bal_blocks();
        same(&serial, &run_amsterdam(&b, &header, true));
        assert_eq!(bal_blocks(), before);
    }
}
