//! `mev_simBundle` (opt-in `mev` namespace): reth's MEV-share bundle simulation.
//!
//! The bundle's transactions run in order on the state after the parent block (default
//! `latest`), in the environment of the next block, and nothing is written. Like reth
//! (`crates/rpc/rpc/src/eth/sim_bundle.rs`): nested bundles up to depth 5 and 50 items each, hash
//! items refused, inclusion checked against the simulated block number, a failed transaction
//! without `canRevert` fails the call, profit is the sum of the fee recipient's balance gains (the author, the
//! parent's sealer unless `coinbase` is set, or its masternode owner once TIPTRC21Fee is active), refunds
//! are taken from the refundable value with a 30 000 gas payout cost each, and `mevGasPrice` is
//! profit over gas. The transactions run as `debug_accountAt` replays them (eth_call rules), so a
//! wrong nonce is not refused here as a block builder would.

use crate::{
    json::{log_json, q, Loc},
    server::{Ctx, Registry},
    types::{Params, RpcError, R},
};
use alloy_primitives::{keccak256, Address, Bytes, U256};
use serde_json::{json, Map, Value};

const MAX_DEPTH: usize = 5;
const MAX_BODY: usize = 50;
const PAYOUT_MAX_COST: u64 = 30_000;
/// Simulated block time step when the request sets none.
const TIME_STEP: u64 = 2;

fn bad(m: &str) -> RpcError {
    RpcError::invalid_params(m.to_string())
}

fn num(v: Option<&Value>) -> Result<Option<u64>, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| bad("expected a quantity")),
        Some(Value::String(s)) => s
            .strip_prefix("0x")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .map(Some)
            .ok_or_else(|| bad("expected a 0x quantity")),
        _ => Err(bad("expected a quantity")),
    }
}

fn u256(v: Option<&Value>) -> Result<Option<U256>, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => s
            .parse::<U256>()
            .map(Some)
            .map_err(|_| bad("expected a quantity")),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(|x| Some(U256::from(x)))
            .ok_or_else(|| bad("expected a quantity")),
        _ => Err(bad("expected a quantity")),
    }
}

/// One transaction of the flattened bundle.
#[derive(Debug)]
struct Item {
    raw: Bytes,
    can_revert: bool,
    block: u64,
    max_block: u64,
    refund_percent: Option<u64>,
    refund_payouts: u64,
}

/// reth `parse_and_flatten_bundle`.
fn flatten(b: &Map<String, Value>, depth: usize, out: &mut Vec<Item>) -> Result<(), RpcError> {
    if depth > MAX_DEPTH {
        return Err(bad("max depth reached"));
    }
    let inc = b
        .get("inclusion")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("invalid inclusion"))?;
    let block = num(inc.get("block"))?.unwrap_or(0);
    let max_block = num(inc.get("maxBlock"))?.unwrap_or(block);
    if max_block < block || block == 0 {
        return Err(bad("invalid inclusion"));
    }
    let body = b
        .get("body")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("invalid bundle"))?;
    if body.len() > MAX_BODY {
        return Err(bad("bundle too large"));
    }
    let validity = b.get("validity").and_then(Value::as_object);
    let refunds: Vec<(u64, u64)> = match validity
        .and_then(|v| v.get("refund"))
        .and_then(Value::as_array)
    {
        Some(rs) => rs
            .iter()
            .map(|r| {
                Ok((
                    num(r.get("bodyIdx"))?.unwrap_or(0),
                    num(r.get("percent"))?.unwrap_or(0),
                ))
            })
            .collect::<Result<_, RpcError>>()?,
        None => Vec::new(),
    };
    let mut total = 0u64;
    for (idx, pct) in &refunds {
        if usize::try_from(*idx).map_or(true, |i| i >= body.len()) || 100 - total < *pct {
            return Err(bad("invalid validity"));
        }
        total += pct;
    }
    let configs = validity
        .and_then(|v| v.get("refundConfig"))
        .and_then(Value::as_array);
    let mut total = 0u64;
    for rc in configs.into_iter().flatten() {
        let pct = num(rc.get("percent"))?.unwrap_or(0);
        if 100 - total < pct {
            return Err(bad("invalid validity"));
        }
        total += pct;
    }
    let refund_payouts = configs.map_or(1, |c| u64::try_from(c.len()).unwrap_or(u64::MAX));
    for (i, item) in body.iter().enumerate() {
        if let Some(tx) = item.get("tx").and_then(Value::as_str) {
            let raw = alloy_primitives::hex::decode(tx).map_err(|_| bad("invalid tx: not hex"))?;
            let idx = u64::try_from(i).unwrap_or(u64::MAX);
            out.push(Item {
                raw: raw.into(),
                can_revert: item
                    .get("canRevert")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                block,
                max_block,
                refund_percent: refunds.iter().find(|(b, _)| *b == idx).map(|(_, p)| *p),
                refund_payouts,
            });
        } else if let Some(inner) = item.get("bundle").and_then(Value::as_object) {
            flatten(inner, depth + 1, out)?;
        } else {
            return Err(bad("invalid bundle"));
        }
    }
    Ok(())
}

/// reth `build_bundle_logs`: the logs nested as the bundle is.
fn nest(b: &Map<String, Value>, flat: &mut std::vec::IntoIter<Vec<Value>>) -> Vec<Value> {
    let mut out = Vec::new();
    for item in b
        .get("body")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if item.get("tx").is_some() {
            out.push(json!({"txLogs": flat.next().map_or(Value::Array(Vec::new()), Value::Array)}));
        } else if let Some(inner) = item.get("bundle").and_then(Value::as_object) {
            out.push(json!({"bundleLogs": nest(inner, flat)}));
        }
    }
    out
}

/// Payout transaction fee and gas for `refund_payouts` transfers of `PAYOUT_MAX_COST` gas each.
fn payout_fee(base_fee: U256, refund_payouts: u64) -> Result<(U256, u64), RpcError> {
    let fee = base_fee
        .checked_mul(U256::from(PAYOUT_MAX_COST))
        .and_then(|v| v.checked_mul(U256::from(refund_payouts)))
        .ok_or_else(|| bad("payout fee overflow"))?;
    let gas = PAYOUT_MAX_COST
        .checked_mul(refund_payouts)
        .ok_or_else(|| bad("payout fee overflow"))?;
    Ok((fee, gas))
}

/// The executor returns only the transactions it ran. A shorter list means the
/// remaining bundle gas was exhausted, including the case where it landed on zero.
fn all_bundle_txs_ran(executed: usize, expected: usize, remaining: u64) -> Result<(), RpcError> {
    if executed != expected {
        return Err(bad(&format!("bundle gas limit exceeded: {remaining}")));
    }
    Ok(())
}

fn sim_bundle(c: &Ctx, p: &Params) -> R {
    let req =
        p.v.first()
            .and_then(Value::as_object)
            .ok_or_else(|| bad("expected a bundle object"))?;
    let empty = Map::new();
    let ov = p.v.get(1).and_then(Value::as_object).unwrap_or(&empty);
    let gas_limit = num(ov.get("gasLimit"))?;
    let cap = c.limits.call_gas_cap;
    if gas_limit.is_some_and(|g| cap != 0 && g > cap) {
        return Err(RpcError::server("intrinsic gas too high"));
    }
    let mut items = Vec::new();
    flatten(req, 1, &mut items)?;
    let parent_ref = [ov.get("parentBlock").cloned().unwrap_or(Value::Null)];
    let sub = Params {
        v: &parent_ref,
        head: p.head,
        head_hash: p.head_hash,
        finalized: p.finalized,
        safe: p.safe,
        earliest: p.earliest,
    };
    let (state_block, parent_hash) = crate::eth::state_block(c, &sub, 0)?;
    let parent =
        c.be.chain
            .header(parent_hash)
            .ok_or_else(|| RpcError::server("header not found"))?;
    let mut h = parent.clone();
    h.parent_hash = parent_hash;
    h.number =
        num(ov.get("blockNumber").or_else(|| ov.get("number")))?.unwrap_or(parent.number + 1);
    h.timestamp = num(ov.get("timestamp").or_else(|| ov.get("time")))?
        .unwrap_or(parent.timestamp.saturating_add(TIME_STEP));
    // the fee recipient's author: the override, else the parent's sealer
    let coinbase = match ov
        .get("coinbase")
        .or_else(|| ov.get("feeRecipient"))
        .filter(|v| !v.is_null())
    {
        Some(cb) => Some(
            serde_json::from_value::<Address>(cb.clone()).map_err(|_| bad("invalid coinbase"))?,
        ),
        None => None,
    };
    if let Some(g) = gas_limit {
        h.gas_limit = g;
    }
    if let Some(b) = u256(ov.get("baseFee").or_else(|| ov.get("baseFeePerGas")))? {
        h.base_fee = Some(b);
    }
    let mut block_gas = if cap == 0 {
        h.gas_limit
    } else {
        h.gas_limit.min(cap)
    };
    for it in &items {
        if h.number < it.block || h.number > it.max_block {
            return Err(bad("invalid inclusion"));
        }
    }
    let raws: Vec<Bytes> = items.iter().map(|i| i.raw.clone()).collect();
    let run = c.be.state.balances_after_each(
        parent_hash,
        h.clone(),
        raws,
        coinbase,
        block_gas,
        c.cancel,
    )?;
    let outs = run.txs;
    let mut before = run.start;
    let (mut profit, mut refundable, mut gas) = (U256::ZERO, U256::ZERO, 0u64);
    let mut flat = Vec::with_capacity(outs.len());
    let loc = Loc {
        block: alloy_primitives::B256::ZERO,
        number: h.number,
        time: h.timestamp,
        index: 0,
        base_fee: h.base_fee,
        blob_base_fee: None,
    };
    let mut log_index = 0u64;
    for (i, (it, (res, after))) in items.iter().zip(outs.iter()).enumerate() {
        if res.failed() && !it.can_revert {
            return Err(bad("bundle transaction failed"));
        }
        block_gas = block_gas
            .checked_sub(res.gas_used)
            .ok_or_else(|| bad(&format!("bundle gas limit exceeded: {block_gas}")))?;
        gas += res.gas_used;
        let diff = after.saturating_sub(before);
        profit += diff;
        if it.refund_percent.is_none() {
            refundable += diff;
        }
        before = *after;
        let hash = keccak256(&it.raw);
        let idx = u64::try_from(i).unwrap_or(u64::MAX);
        let mut logs = Vec::with_capacity(res.logs.len());
        for l in &res.logs {
            let mut v = log_json(l, &loc, hash, idx, log_index, false);
            v["blockHash"] = Value::Null;
            logs.push(v);
            log_index += 1;
        }
        flat.push(logs);
    }
    all_bundle_txs_ran(outs.len(), items.len(), block_gas)?;
    let base_fee = h.base_fee.unwrap_or(U256::ZERO);
    for it in &items {
        if let Some(pct) = it.refund_percent {
            let (fee, payout_gas) = payout_fee(base_fee, it.refund_payouts)?;
            gas = gas
                .checked_add(payout_gas)
                .ok_or_else(|| bad("payout fee overflow"))?;
            let payout = refundable
                .checked_mul(U256::from(pct))
                .ok_or_else(|| bad("payout value overflow"))?
                / U256::from(100u64);
            if fee > payout {
                return Err(bad("bundle simulation returned negative profit"));
            }
            profit = profit
                .checked_sub(payout)
                .ok_or_else(|| bad("bundle simulation returned negative profit"))?;
        }
    }
    let mev_gas_price = if gas == 0 {
        U256::ZERO
    } else {
        profit / U256::from(gas)
    };
    Ok(json!({
        "success": true,
        "stateBlock": q(state_block),
        "mevGasPrice": format!("{mev_gas_price:#x}"),
        "profit": format!("{profit:#x}"),
        "refundableValue": format!("{refundable:#x}"),
        "gasUsed": q(gas),
        "logs": nest(req, &mut flat.into_iter()),
    }))
}

pub fn register(r: &mut Registry) {
    r.add("mev_simBundle", crate::server::Cost::C3, sim_bundle);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(v: Value) -> Result<Vec<Item>, RpcError> {
        let mut out = Vec::new();
        flatten(v.as_object().unwrap(), 1, &mut out).map(|()| out)
    }

    #[test]
    fn flattening_follows_reth() {
        let tx = json!({"tx": "0x01", "canRevert": true});
        let inner = json!({"inclusion": {"block": "0x5"}, "body": [tx]});
        let got = bundle(json!({
            "inclusion": {"block": "0x2", "maxBlock": "0x9"},
            "body": [{"tx": "0x02"}, {"bundle": inner}],
            "validity": {"refund": [{"bodyIdx": 0, "percent": 10}], "refundConfig": [{"address": "0x00", "percent": 50}, {"address": "0x00", "percent": 50}]}
        }))
        .unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(
            (
                got[0].block,
                got[0].max_block,
                got[0].refund_percent,
                got[0].refund_payouts
            ),
            (2, 9, Some(10), 2)
        );
        assert!(!got[0].can_revert);
        assert_eq!(
            (
                got[1].block,
                got[1].max_block,
                got[1].refund_percent,
                got[1].refund_payouts
            ),
            (5, 5, None, 1)
        );
        assert!(got[1].can_revert);
    }

    #[test]
    fn bad_bundles_are_refused_with_reths_messages() {
        let inc = json!({"block": "0x1"});
        let msg = |v: Value| bundle(v).unwrap_err().message;
        assert_eq!(
            msg(json!({"inclusion": {"block": "0x0"}, "body": []})),
            "invalid inclusion"
        );
        assert_eq!(
            msg(json!({"inclusion": {"block": 3, "maxBlock": 2}, "body": []})),
            "invalid inclusion"
        );
        assert_eq!(
            msg(json!({"inclusion": inc, "body": [{"hash": "0x00"}]})),
            "invalid bundle"
        );
        let big: Vec<Value> = (0..51).map(|_| json!({"tx": "0x01"})).collect();
        assert_eq!(
            msg(json!({"inclusion": inc, "body": big})),
            "bundle too large"
        );
        assert_eq!(
            msg(
                json!({"inclusion": inc, "body": [{"tx": "0x01"}], "validity": {"refund": [{"bodyIdx": 1, "percent": 1}]}})
            ),
            "invalid validity"
        );
        let mut deep = json!({"inclusion": inc, "body": [{"tx": "0x01"}]});
        for _ in 0..5 {
            deep = json!({"inclusion": inc, "body": [{"bundle": deep}]});
        }
        assert_eq!(msg(deep), "max depth reached");
    }

    #[test]
    fn logs_nest_like_the_bundle() {
        let b = json!({"body": [{"tx": "0x01"}, {"bundle": {"body": [{"tx": "0x02"}]}}]});
        let got = nest(
            b.as_object().unwrap(),
            &mut vec![vec![json!(1)], vec![json!(2)]].into_iter(),
        );
        assert_eq!(
            got,
            vec![
                json!({"txLogs": [1]}),
                json!({"bundleLogs": [{"txLogs": [2]}]})
            ]
        );
    }

    #[test]
    fn a_payout_fee_that_does_not_fit_in_u256_is_refused() {
        let err = payout_fee(U256::MAX, 1).unwrap_err();
        assert_eq!(err.message, "payout fee overflow");
    }

    #[test]
    fn a_payout_gas_cost_that_does_not_fit_in_u64_is_refused() {
        let err = payout_fee(U256::from(1u64), u64::MAX).unwrap_err();
        assert_eq!(err.message, "payout fee overflow");
    }

    #[test]
    fn a_small_payout_fee_is_the_product_of_the_base_fee_and_the_payout_cost() {
        let (fee, gas) = payout_fee(U256::from(2u64), 3).unwrap();
        assert_eq!(fee, U256::from(2u64 * PAYOUT_MAX_COST * 3));
        assert_eq!(gas, PAYOUT_MAX_COST * 3);
    }

    #[test]
    fn all_transactions_must_have_run_or_the_gas_limit_was_exceeded() {
        assert!(all_bundle_txs_ran(3, 3, 100).is_ok());
        let err = all_bundle_txs_ran(1, 3, 0).unwrap_err();
        assert_eq!(err.message, "bundle gas limit exceeded: 0");
    }
}
