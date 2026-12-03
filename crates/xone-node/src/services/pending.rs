//! Read-only pending execution view: the canonical head plus executable pool
//! transactions, with no seal and no write to the store.

use std::{
    collections::HashSet,
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use alloy_primitives::{Address, Bytes, B256};
use xone_builder::producer::build::{assemble, select, Commit, Params};
use xone_consensus::verify::Body;
use xone_executor::{execute_unsealed, BlockOutcome};
use xone_primitives::{BlockNonce, Header};
use xone_rpc::{
    api::{BlockView, CallOutput, CallRequest},
    exec,
    types::RpcError,
};
use xone_state::OverlayRead;
use xone_sync::{bootstrap::retention::Class, chain::ChainRead};

use super::{
    core::{Core, Dyn},
    hist::HistInner,
    pool::PoolShared,
    to_wire,
};

/// Builds the unsealed pending block and, when execution succeeds, the state diff of that body.
pub fn snapshot(
    core: &Core,
    pool: &PoolShared,
    cancel: &AtomicBool,
) -> Result<(BlockView, Option<BlockOutcome>), RpcError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(RpcError::server("request cancelled"));
    }
    core.held()
        .map_or(Ok(()), |h| h.is_within(Class::State, core.head().0))?;
    let (number, parent_hash) = core.head();
    let parent = core
        .hist
        .read()
        .header_by_hash(parent_hash)
        .map(|h| h.into_owned())
        .ok_or_else(|| RpcError::server("header not found"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(parent.timestamp);
    let mut header = parent.clone();
    header.parent_hash = parent_hash;
    header.number = number.saturating_add(1);
    header.timestamp = now.max(parent.timestamp.saturating_add(1));
    header.gas_used = 0;
    header.nonce = BlockNonce::default();
    header.mix_digest = B256::ZERO;
    header.validator = Bytes::new();
    header.extra_data = Bytes::new();
    header.bloom = Default::default();

    let base_fee = header.base_fee.and_then(|b| u128::try_from(b).ok());
    let (cands, raws) = pool.pending_raws(base_fee.unwrap_or(0), false);
    let params = Params {
        number: header.number,
        gas_limit: header.gas_limit,
        soft_gas_cap: 0,
        base_fee,
        max_sign_txs: match core.spec.xdpos.max_masternodes_v2 {
            0 => 256,
            m => 2 * usize::try_from(m).unwrap_or(128),
        },
        fifo: false,
        priority: pool.priority_senders(),
    };
    let mut refused: HashSet<(Address, u64)> = HashSet::new();
    let mut body = Body {
        transactions: Vec::new(),
        uncles: vec![],
        withdrawals: core.spec.amsterdam.is_active(header.number).then(Vec::new),
    };
    let mut outcome = None;
    let author = header.coinbase;
    for _ in 0..8 {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let mut pending = cands.clone();
        for (a, list) in pending.iter_mut() {
            if let Some(n) = refused.iter().filter(|r| r.0 == *a).map(|r| r.1).min() {
                list.retain(|c| c.tx.tx.nonce < n);
            }
        }
        let txs = select(pending, &params, |t| Commit::Used(t.tx.gas));
        body.transactions = txs
            .iter()
            .filter_map(|t| raws.get(&t.hash).cloned())
            .collect();
        match execute_on(core, &parent, &header, author, &body)? {
            Ok(o) => {
                outcome = Some(o);
                break;
            }
            Err(
                xone_executor::ExecError::Tx { index, .. }
                | xone_executor::ExecError::Execution { index, .. }
                | xone_executor::ExecError::GasLimitReached { index }
                | xone_executor::ExecError::Special { index, .. },
            ) if index < txs.len() => {
                refused.insert((txs[index].from(), txs[index].tx.nonce));
            }
            Err(_) => break,
        }
    }
    if let Some(o) = outcome.as_ref() {
        let roots = xone_builder::producer::build::Roots::from(o);
        header = assemble(header, &roots);
    }
    let hash = header.hash();
    let raw = alloy_rlp::encode(xone_net::eth::Block {
        header: header.clone(),
        transactions: body.transactions.iter().map(to_wire).collect(),
        uncles: body.uncles.clone(),
        withdrawals: body
            .withdrawals
            .as_ref()
            .map(|w| w.iter().cloned().map(xone_net::eth::Raw).collect()),
    });
    let view = BlockView {
        hash,
        header,
        txs: body.transactions,
        uncles: body.uncles,
        raw: Bytes::from(raw),
        td: None,
        withdrawals: body.withdrawals,
    };
    Ok((view, outcome))
}

pub(super) fn execute_on(
    core: &Core,
    parent: &Header,
    header: &Header,
    author: Address,
    body: &Body,
) -> Result<Result<BlockOutcome, xone_executor::ExecError>, RpcError> {
    // store, then history: the order of `RpcState::with_block` (see the lock order there)
    let mut out = None;
    core.chain
        .reader()
        .with_state(parent.hash(), &mut |s| {
            let hist = core.hist.read();
            out = Some(execute_unsealed(
                &core.spec,
                &Dyn(s),
                header,
                author,
                body,
                parent,
                &*hist,
            ));
        })
        .map_err(|e| RpcError::server(e.to_string()))?;
    out.ok_or_else(|| RpcError::server("no head state"))
}

pub fn pending_block(core: &Core, pool: &PoolShared) -> Result<Option<BlockView>, RpcError> {
    snapshot(core, pool, &AtomicBool::new(false)).map(|(b, _)| Some(b))
}

pub fn with_pending<R>(
    core: &Core,
    pool: &PoolShared,
    cancel: &AtomicBool,
    f: impl FnOnce(&Dyn<'_>, &Header, &HistInner) -> R,
) -> Result<R, RpcError> {
    let (view, outcome) = snapshot(core, pool, cancel)?;
    let parent = core.head().1;
    let mut f = Some(f);
    let mut out = None;
    core.chain
        .reader()
        .with_state(parent, &mut |s| {
            if let Some(f) = f.take() {
                let hist = core.hist.read();
                match outcome.as_ref() {
                    Some(o) => {
                        let ov = OverlayRead {
                            base: &Dyn(s),
                            diffs: vec![o.diff.clone()],
                        };
                        out = Some(f(&Dyn(&ov), &view.header, &hist));
                    }
                    None => {
                        out = Some(f(&Dyn(s), &view.header, &hist));
                    }
                }
            }
        })
        .map_err(|e| RpcError::server(e.to_string()))?;
    out.ok_or_else(|| RpcError::internal("pending state not read"))
}

pub fn call(
    core: &Core,
    pool: &PoolShared,
    req: &CallRequest,
    cancel: &AtomicBool,
) -> Result<CallOutput, RpcError> {
    let spec = &core.spec;
    with_pending(core, pool, cancel, |view, header, hist| {
        exec::call(spec, view, header, hist, req, cancel)
    })?
}

pub fn estimate_gas(
    core: &Core,
    pool: &PoolShared,
    req: &CallRequest,
    gas_cap: u64,
    cancel: &AtomicBool,
) -> Result<u64, RpcError> {
    let spec = &core.spec;
    with_pending(core, pool, cancel, |view, header, hist| {
        exec::estimate_gas(spec, view, header, hist, req, gas_cap, cancel)
    })?
}

pub fn create_access_list(
    core: &Core,
    pool: &PoolShared,
    req: &CallRequest,
    cancel: &AtomicBool,
) -> Result<xone_rpc::api::AccessListOut, RpcError> {
    let spec = &core.spec;
    with_pending(core, pool, cancel, |view, header, hist| {
        exec::create_access_list(spec, view, header, hist, req, cancel)
    })?
}
