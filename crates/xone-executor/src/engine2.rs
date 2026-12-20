//! `--exec.backend evm2` in the block executor: each plain EVM transaction of a block runs on evm2
//! 1.0.0 (cargo feature `evm2-backend`) instead of revm, on the same block state.
//!
//! evm2 reads the block's overlay through [`xone_evm::api::DbState`] (so EIP-7928 reads are
//! recorded as for revm) and its changes are committed into the overlay through the same
//! [`CommitState`] as revm's, as neutral [`ChangedAccount`]s. The Ethereum system calls (EIP-4788,
//! EIP-2935, EIP-7002/7251, EIP-8282) run on evm2 too ([`system_call`]), outside `eth_simulateV1`
//! and before Bogota. Everything else of the block stays on the revm block EVM: special
//! transactions, traced and live-traced runs and `eth_simulateV1` runs. The `--exec.parallel` path speculates on evm2 too (fee credit held back,
//! [`run`] with `defer_fee`), and its BAL-scheduled Amsterdam path runs each transaction on evm2.
//! EIP-8141 frame transactions run on revm only. A transaction evm2 refuses
//! ([`xone_evm::api::ExecError::Unsupported`]: Bogota, an EIP-7702 authorization whose signer does
//! not recover) or whose result the wide-balance guard refuses (option D, `xone_evm::wide_guard`:
//! a wide sender, a wide loaded account, headroom, conservation) runs on revm. evm2 commits only
//! after the guard accepts, so a refused transaction left nothing behind and revm runs it from the
//! same state: the per-transaction fallback gives the block revm would give, without re-running
//! the transactions before it. [`counts`] says how many ran where.

use crate::{overlay::Overlay, tx::Tx, Env, ExecError};
use alloy_primitives::{Address, Bytes, Log, U256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Mutex, PoisonError,
};
use xone_chainspec::ChainSpec;
use xone_evm::{
    api::Engine,
    spec::{XdcBlock, XdcRules},
};
use xone_state::StateRead;

static EVM2: AtomicBool = AtomicBool::new(false);
static RAN: AtomicU64 = AtomicU64::new(0);
static SYSTEM_CALLS: AtomicU64 = AtomicU64::new(0);
static ON_REVM: Mutex<BTreeMap<&'static str, u64>> = Mutex::new(BTreeMap::new());
static DIVERGED: Mutex<Vec<String>> = Mutex::new(Vec::new());

thread_local! {
    /// The transaction evm2 just rejected and why, until revm has run it.
    static REJECTED: std::cell::RefCell<Option<(usize, String)>> =
        const { std::cell::RefCell::new(None) };
}

/// revm ran transaction `index` to the end: if evm2 had rejected it, that is a divergence.
pub(crate) fn revm_ran(index: usize) {
    if let Some((i, why)) = REJECTED.with(|r| r.borrow_mut().take()) {
        if i == index {
            let line = format!("transaction {index}: evm2 rejected it ({why}), revm ran it");
            eprintln!("exec.backend evm2: DIVERGENCE {line}");
            if let Ok(mut d) = DIVERGED.lock() {
                // a long-running node keeps the first ones; the log has every one
                if d.len() < 1024 {
                    d.push(line);
                }
            }
        }
    }
}

/// Select the engine of the block executor's transactions. revm is the default; evm2 needs a build
/// with `--features evm2-backend`.
pub fn set_backend(e: Engine) -> Result<(), String> {
    if !e.built() {
        return Err(format!(
            "--exec.backend {e}: this build has no {e} backend; rebuild with `--features evm2-backend`"
        ));
    }
    EVM2.store(e == Engine::Evm2, Ordering::Relaxed);
    Ok(())
}

/// The engine of the block executor's transactions.
pub fn backend() -> Engine {
    if EVM2.load(Ordering::Relaxed) {
        Engine::Evm2
    } else {
        Engine::Revm
    }
}

/// With evm2 selected: the transactions that ran on evm2, and those that ran on revm, by reason.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    pub evm2: u64,
    pub revm: BTreeMap<&'static str, u64>,
    /// Ethereum system calls (EIP-4788, EIP-2935, EIP-7002/7251, EIP-8282) evm2 ran.
    pub system_calls: u64,
    /// Transactions evm2 rejected and revm ran: divergences.
    pub diverged: Vec<String>,
}

impl std::fmt::Display for Counts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let on_revm: u64 = self.revm.values().sum();
        write!(
            f,
            "exec.backend evm2: {} transaction(s) on evm2, {on_revm} on revm, {} system call(s) on evm2",
            self.evm2, self.system_calls
        )?;
        for (why, n) in &self.revm {
            write!(f, "\nexec.backend evm2: {n} on revm: {why}")?;
        }
        write!(
            f,
            "\nexec.backend evm2: {} divergence(s) (evm2 rejected, revm ran)",
            self.diverged.len()
        )?;
        for d in self.diverged.iter().take(20) {
            write!(f, "\nexec.backend evm2: DIVERGENCE {d}")?;
        }
        Ok(())
    }
}

/// What ran where since the process started.
pub fn counts() -> Counts {
    Counts {
        evm2: RAN.load(Ordering::Relaxed),
        system_calls: SYSTEM_CALLS.load(Ordering::Relaxed),
        revm: ON_REVM
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
        diverged: DIVERGED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
    }
}

/// A transaction of the evm2 path that runs on revm instead.
pub(crate) fn on_revm(why: &'static str) {
    if let Ok(mut m) = ON_REVM.lock() {
        *m.entry(why).or_default() += 1;
    }
}

/// One message evm2 ran outside a block (a traced `eth_call`-style message).
#[cfg(feature = "evm2-backend")]
pub(crate) fn on_evm2() {
    RAN.fetch_add(1, Ordering::Relaxed);
}

/// One transaction evm2 ran and committed.
pub(crate) struct Ran {
    pub gas: u64,
    pub execution_gas: u64,
    pub state_gas: u64,
    pub total_gas_spent: u64,
    pub success: bool,
    pub logs: Vec<Log>,
    pub output: Bytes,
    pub halt: Option<String>,
    pub touched: Vec<Address>,
    /// The prestateTracer's trace, when one was asked for.
    pub prestate: Option<crate::trace::TxTrace>,
    /// With `defer_fee`: the fee recipient's credit, not paid (who receives what).
    pub fee: Option<(Address, U256)>,
}

/// Run `t` on evm2 on the block's state `db` and commit what it changed; `None` when evm2 refuses
/// it (the caller runs it on revm, nothing was committed). `token` is the TRC21 token the
/// transaction pays its fee with and that token's capacity, priced at `token_price`. `tracer`
/// sees the hooks of a transaction evm2 keeps (see [`xone_evm::api::evm2_block_tx`]). With
/// `defer_fee` (the parallel path's speculation, untraced: `tracer` and `prestate` are `None`) the
/// fee recipient is not credited; [`Ran::fee`] holds the credit for the caller to pay in block
/// order, as revm's `defer_fee` (see [`xone_evm::api::evm2_spec_tx`]).
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "evm2-backend")]
pub(crate) fn run<V: StateRead, E: Env, T: xone_evm::api::Tracer>(
    db: &mut Overlay<'_, V, E>,
    spec: &ChainSpec,
    rules: &XdcRules,
    block: &XdcBlock,
    fee_owner: Option<Address>,
    wide: &mut BTreeSet<Address>,
    t: &Tx,
    token: Option<(Address, U256)>,
    token_price: u128,
    eip158: bool,
    index: usize,
    tracer: Option<&mut T>,
    prestate: Option<crate::trace::PrestateConfig>,
    defer_fee: bool,
) -> Result<Option<Ran>, ExecError> {
    REJECTED.with(|r| r.borrow_mut().take());
    if rules.proof_frames {
        // the EIP-8141 claim-only verifier addresses are a revm handler rule; evm2 has none
        on_revm("a transaction under proofFramesTime");
        return Ok(None);
    }
    use xone_evm::{
        api::{self, Auth, DbState, ExecError as E2, TxInput},
        engine::{Changed, CommitState},
    };
    let mut authorizations = Vec::with_capacity(t.authorizations.len());
    for (i, a) in t.authorizations.iter().enumerate() {
        // `None` inside: the signer does not recover, and evm2 skips only that authorization
        let Some(authority) = t.authorities.get(i).copied() else {
            on_revm("an EIP-7702 authorization whose signer was not recovered");
            return Ok(None);
        };
        authorizations.push(Auth {
            chain_id: a.chain_id,
            address: a.address,
            nonce: a.nonce,
            authority,
        });
    }
    let input = TxInput {
        ty: t.ty,
        caller: t.from,
        to: t.to,
        value: t.value,
        data: t.data.clone(),
        nonce: t.nonce,
        gas_limit: t.gas,
        gas_price: if token.is_some() {
            token_price
        } else {
            t.gas_price_u128()
        },
        priority_fee: if token.is_some() {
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
        token_fee: token.map(|(_, c)| c),
        blob_hashes: t.blob_hashes.clone(),
        max_fee_per_blob_gas: t.blob_fee_cap.unwrap_or(0),
    };
    // the prestateTracer runs on the neutral hooks in place of `tracer`
    let mut pre =
        prestate.map(|_| crate::prestate::PrestateTracer::new(&input, block.beneficiary, rules));
    let run = match pre.as_mut() {
        None if defer_fee => api::evm2_spec_tx(
            DbState(&mut *db),
            spec,
            rules.clone(),
            block,
            fee_owner,
            wide,
            &input,
        ),
        Some(p) => api::evm2_block_tx(
            DbState(&mut *db),
            spec,
            rules.clone(),
            block,
            fee_owner,
            wide,
            &input,
            Some(p),
        ),
        None => api::evm2_block_tx(
            DbState(&mut *db),
            spec,
            rules.clone(),
            block,
            fee_owner,
            wide,
            &input,
            tracer,
        ),
    };
    let run = match run {
        Ok(Ok(r)) => r,
        Ok(Err(trigger)) => {
            use xone_evm::wide_guard::WideTrigger;
            on_revm(match trigger {
                WideTrigger::WideAccount(_) => "wide-balance guard: a wide account",
                WideTrigger::Headroom => "wide-balance guard: headroom",
                WideTrigger::Conservation => "wide-balance guard: conservation",
            });
            return Ok(None);
        }
        Err(E2::Database(e)) => return Err(ExecError::State(e)),
        // revm gives the verdict and its error text (the one geth-mapped tests and callers
        // read); revm accepting what evm2 rejected is a divergence ([`revm_ran`])
        Err(E2::Rejected(m)) => {
            on_revm("evm2 rejected it; revm gives the verdict");
            REJECTED.with(|r| *r.borrow_mut() = Some((index, m)));
            return Ok(None);
        }
        Err(E2::Unsupported(_)) => {
            on_revm("evm2 refused it (Bogota or a row it does not carry)");
            return Ok(None);
        }
    };
    // the earlier values come from the state before the transaction: finish before the commit
    let prestate = match (pre, prestate) {
        (Some(p), Some(cfg)) => Some(
            p.finish(&mut DbState(&mut *db), &run.diff, cfg)
                .map_err(ExecError::State)?,
        ),
        _ => None,
    };
    db.commit_changes(
        run.changes
            .iter()
            .map(|(a, c)| (*a, Changed::from_account(c))),
        eip158,
    )?;
    RAN.fetch_add(1, Ordering::Relaxed);
    note_wide(db, run.changes.iter().map(|(a, _)| a), wide);
    Ok(Some(Ran {
        prestate,
        gas: run.result.gas_used,
        execution_gas: run.result.execution_gas,
        state_gas: run.result.state_gas,
        total_gas_spent: run.total_gas_spent,
        success: run.result.success,
        logs: run.result.logs,
        output: run.output,
        halt: run.halt,
        touched: run.changes.into_iter().map(|(a, _)| a).collect(),
        fee: run.deferred_fee,
    }))
}

/// Without the evm2 backend every transaction runs on revm.
#[allow(clippy::too_many_arguments)]
#[cfg(not(feature = "evm2-backend"))]
pub(crate) fn run<V: StateRead, E: Env, T: xone_evm::api::Tracer>(
    _: &mut Overlay<'_, V, E>,
    _: &ChainSpec,
    _: &XdcRules,
    _: &XdcBlock,
    _: Option<Address>,
    _: &mut BTreeSet<Address>,
    _: &Tx,
    _: Option<(Address, U256)>,
    _: u128,
    _: bool,
    _: usize,
    _: Option<&mut T>,
    _: Option<crate::trace::PrestateConfig>,
    _: bool,
) -> Result<Option<Ran>, ExecError> {
    Ok(None)
}

/// With evm2 selected: run the Ethereum system call to `to` with `data` on evm2 on the block's
/// state `db` and commit what it loaded and changed, as revm's `system_call` and `commit_tx` do
/// (a failed call commits its reads). `Ok(None)`: the call runs on revm (revm selected, or evm2
/// refuses it; nothing was committed). The per-call evm2 instance becomes the block's own once the
/// seam is block-scoped.
#[cfg(feature = "evm2-backend")]
pub(crate) fn system_call<V: StateRead, E: Env>(
    db: &mut Overlay<'_, V, E>,
    spec: &ChainSpec,
    rules: &XdcRules,
    block: &XdcBlock,
    to: Address,
    data: Bytes,
    eip158: bool,
) -> Result<Option<xone_evm::engine::SystemOutcome>, ExecError> {
    use xone_evm::{
        api::{self, DbState, ExecError as E2},
        engine::{Changed, CommitState},
    };
    if backend() != Engine::Evm2 {
        return Ok(None);
    }
    let run = match api::evm2_system_call(DbState(&mut *db), spec, rules, block, to, data) {
        Ok(r) => r,
        Err(E2::Database(e)) => return Err(ExecError::State(e)),
        Err(E2::Unsupported(_) | E2::Rejected(_)) => {
            on_revm("a system call evm2 does not run (Bogota)");
            return Ok(None);
        }
    };
    db.commit_changes(
        run.changes
            .iter()
            .map(|(a, c)| (*a, Changed::from_account(c))),
        eip158,
    )?;
    SYSTEM_CALLS.fetch_add(1, Ordering::Relaxed);
    Ok(Some(run.outcome))
}

/// Without the evm2 backend every system call runs on revm.
#[cfg(not(feature = "evm2-backend"))]
pub(crate) fn system_call<V: StateRead, E: Env>(
    _: &mut Overlay<'_, V, E>,
    _: &ChainSpec,
    _: &XdcRules,
    _: &XdcBlock,
    _: Address,
    _: Bytes,
    _: bool,
) -> Result<Option<xone_evm::engine::SystemOutcome>, ExecError> {
    Ok(None)
}

/// Keep `wide` (the accounts whose true balance is above 2^256) in step with the block state after
/// a transaction changed `touched`, whichever engine ran it.
pub(crate) fn note_wide<'a, V: StateRead, E: Env>(
    db: &Overlay<'_, V, E>,
    touched: impl Iterator<Item = &'a Address>,
    wide: &mut BTreeSet<Address>,
) {
    for a in touched {
        if db.account(*a).is_some_and(|x| x.balance.is_wide()) {
            wide.insert(*a);
        } else {
            wide.remove(a);
        }
    }
}
