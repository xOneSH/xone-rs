//! The `overlay` namespace (Erigon `rpc/jsonrpc/overlay_api.go`, Nethermind
//! `IOverlayRpcModule`): history re-run with replaced contract code. Opt-in (`--http.api overlay`).
//! Nothing it executes is written to storage.

use crate::{
    api::CallRequest,
    eth::{loc, log_blocks, logs_overflow},
    json::{hex, log_json},
    server::{Cost, Ctx, Registry},
    subscriptions::LogFilter,
    types::{Params, RpcError, R},
};
use alloy_primitives::Bytes;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use xone_sync::bootstrap::retention::Class;

pub fn register(r: &mut Registry) {
    r.add("overlay_callConstructor", Cost::C3, call_constructor);
    r.add("overlay_getLogs", Cost::C3, get_logs);
}

/// `overlay_callConstructor(address, code)`: `{code}`, the runtime code that `code` returns as the
/// init code of the transaction that created `address`, run as `eth_call` on the state before
/// that block. `null` when no top-level transaction created `address`.
// ponytail: earlier transactions of the creation block are not replayed first; replay them with
// `trace_sequence` when a constructor depends on them.
fn call_constructor(c: &Ctx, p: &Params) -> R {
    let who = p.address(0)?;
    let code = Bytes::from(p.bytes(1)?);
    let Some((n, raw, _, _)) = crate::ots::creator_tx(c, who)? else {
        return Ok(Value::Null);
    };
    // a contract made by a factory has no init code of its own to re-run
    let Ok(t) = xone_executor::tx::decode_stored(&raw, c.be.chain.spec().chain_id, None) else {
        return Ok(Value::Null);
    };
    if t.to.is_some() || t.from.create(t.nonce) != who {
        return Ok(Value::Null);
    }
    let parent = n
        .checked_sub(1)
        .and_then(|n| c.be.chain.hash_by_number(n))
        .ok_or_else(|| RpcError::server("the creation block has no parent state"))?;
    c.be.chain.history(Class::State, n - 1)?;
    let req = CallRequest {
        from: Some(t.from),
        gas: Some(t.gas),
        value: Some(t.value),
        data: code,
        ..Default::default()
    };
    let out = c.be.state.call(parent, &req, c.cancel)?;
    if let Some(e) = out.error {
        return Err(RpcError::server(e));
    }
    Ok(json!({"code": hex(&out.output)}))
}

/// `overlay_getLogs(filter, stateOverride)`: each block of the `eth_getLogs` range re-executes on
/// its parent state with `stateOverride` applied first; the logs that match `filter`, under the
/// `eth_getLogs` block-span and result caps.
fn get_logs(c: &Ctx, p: &Params) -> R {
    let o = p.obj(0)?;
    let filter = LogFilter::parse_with(o, c.limits.log_query_limit)?;
    let overrides = crate::overrides::state(p.opt(1), 1, false)?;
    let (_, blocks) = log_blocks(c, o, &filter)?;
    let spans: Vec<Option<u64>> = blocks.iter().map(|(n, _)| *n).collect();
    let mut out = Vec::new();
    for (k, (_, bh)) in blocks.into_iter().enumerate() {
        if c.cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        let b =
            c.be.chain
                .block(bh)
                .ok_or_else(|| RpcError::server("unknown block"))?;
        if b.txs.is_empty() {
            continue;
        }
        c.be.chain
            .history(Class::State, b.header.number.saturating_sub(1))?;
        let logs = c.be.state.overlay_logs(bh, overrides.clone(), c.cancel)?;
        let mut idx = 0u64;
        for (i, tx_logs) in logs.iter().enumerate() {
            let l = loc(c.be.chain.spec(), &b, i);
            let tx = b
                .txs
                .get(i)
                .map(|t| xone_executor::tx::tx_hash(t))
                .ok_or_else(|| RpcError::internal("logs without transaction"))?;
            for (j, lg) in tx_logs.iter().enumerate() {
                if filter.matches(lg.address, lg.data.topics()) {
                    let at = crate::json::log_index(
                        c.be.chain.spec(),
                        l.time,
                        idx,
                        u64::try_from(j).unwrap_or(u64::MAX),
                    );
                    out.push(log_json(lg, &l, tx, l.index, at, false));
                }
                idx += 1;
            }
        }
        if c.limits.logs_results != 0 && out.len() > c.limits.logs_results {
            return Err(logs_overflow(c.limits.logs_results, &spans, k));
        }
    }
    Ok(Value::Array(out))
}
