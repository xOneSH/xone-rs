//! `txpool_*` (geth `internal/ethapi/api.go` `TxPoolAPI`: `Content`, `Status`, `Inspect`).

use crate::{
    json::{q, tx_json},
    server::{Cost, Ctx, Registry},
    types::{RpcError, R},
};
use alloy_primitives::{Address, Bytes};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

pub fn register(r: &mut Registry) {
    crate::ops_compat::register_txpool(r);
    r.add("txpool_status", Cost::C0, |c, _| {
        let (p, qd) = c.be.pool.status();
        Ok(json!({"pending": q(u64::try_from(p).unwrap_or(u64::MAX)), "queued": q(u64::try_from(qd).unwrap_or(u64::MAX))}))
    });
    // why a transaction is queued and what makes it executable; mined ones from the chain
    r.add("txpool_getLifecycle", Cost::C1, |c, p| {
        let h = p.hash(0)?;
        let mut v = c.be.pool.lifecycle(h).unwrap_or(serde_json::json!(null));
        if v["status"] == "mined" {
            if let Some((bh, i)) = c.be.chain.tx_location(h) {
                if let Some(m) = v.as_object_mut() {
                    m.insert("blockHash".into(), serde_json::json!(bh));
                    m.insert("transactionIndex".into(), serde_json::json!(q(i)));
                }
            }
        }
        Ok(v)
    });
    r.add("txpool_diagnose", Cost::C1, |c, p| {
        let h = p.hash(0)?;
        let mut v =
            c.be.pool
                .diagnose(h)
                .ok_or_else(|| RpcError::server("txpool_diagnose is not served by this backend"))?;
        if v["status"] == "unknown" {
            if let Some((bh, i)) = c.be.chain.tx_location(h) {
                v = json!({"status": "mined", "blockHash": bh, "transactionIndex": q(i)});
            }
        }
        if let Some(m) = v.as_object_mut() {
            m.insert("hash".into(), json!(h));
            m.insert("head".into(), json!(q(c.be.chain.head().0)));
        }
        Ok(v)
    });
    r.add("txpool_content", Cost::C2, |c, _| {
        render(c, |raw, id| tx_json(raw, id, None))
    });
    r.add("txpool_inspect", Cost::C2, |c, _| render(c, inspect_line));
    // first-seen and full vs announced propagation, no peer secrets
    r.add("txpool_propagationStats", Cost::C1, |c, _| {
        Ok(c.be.pool.propagation_stats())
    });
    r.add("txpool_newPropagationStats", Cost::C1, |c, _| {
        Ok(c.be.pool.new_propagation_stats())
    });
    // geth `TxPoolAPI.ContentFrom`, the pending and queued transactions of one sender by nonce
    r.add("txpool_contentFrom", Cost::C1, |c, p| {
        let from = p.address(0)?;
        let id = c.be.chain.spec().chain_id;
        let (pending, queued) = c.be.pool.content();
        let side = |txs: Option<&Vec<Bytes>>| -> R {
            let mut by = Map::new();
            for raw in txs.into_iter().flatten() {
                by.insert(entry_key(raw, id)?, tx_json(raw, id, None)?);
            }
            Ok(Value::Object(by))
        };
        Ok(json!({"pending": side(pending.get(&from))?, "queued": side(queued.get(&from))?}))
    });
}

/// The key of a pool transaction under its sender: the nonce as a decimal string (geth).
fn entry_key(raw: &Bytes, chain_id: u64) -> Result<String, RpcError> {
    let t = xone_executor::tx::decode_stored(raw, chain_id, None)
        .map_err(|e| RpcError::internal(e.to_string()))?;
    Ok(t.nonce.to_string())
}

/// `geth` `fmt.Sprintf("%s: %v wei + %v gas x %v wei", to, value, gas, gasPrice)`. An EIP-8141
/// frame transaction has no single `to`, gas limit or gas price: it reads `<n> frames: <sum of the
/// frame values> wei + <max gas> gas × <maxFee / max gas> wei`, the most it can use and the fee cap
/// per gas that `maxFee` gives over it.
fn inspect_line(raw: &Bytes, chain_id: u64) -> R {
    let t = xone_executor::tx::decode_stored(raw, chain_id, None)
        .map_err(|e| RpcError::internal(e.to_string()))?;
    if let Some(f) = t.frame.as_deref() {
        let gas = f.max_gas();
        let value = f.frames.iter().fold(alloy_primitives::U256::ZERO, |a, fr| {
            a.saturating_add(fr.value)
        });
        let price = f.max_fee() / alloy_primitives::U256::from(gas.max(1));
        return Ok(Value::String(format!(
            "{} frames: {value} wei + {gas} gas \u{d7} {price} wei",
            f.frames.len()
        )));
    }
    let to =
        t.to.map_or_else(|| "contract creation".to_owned(), |a| format!("{a:#x}"));
    Ok(Value::String(format!(
        "{to}: {} wei + {} gas \u{d7} {} wei",
        t.value, t.gas, t.gas_price
    )))
}

/// `{"pending": {from: {nonce: x}}, "queued": ...}`, nonces as decimal strings.
fn render(c: &Ctx, f: fn(&Bytes, u64) -> R) -> R {
    let id = c.be.chain.spec().chain_id;
    let (pending, queued) = c.be.pool.content();
    let side = |m: BTreeMap<Address, Vec<Bytes>>| -> R {
        let mut o = Map::new();
        for (from, txs) in m {
            let mut by = Map::new();
            for raw in txs {
                by.insert(entry_key(&raw, id)?, f(&raw, id)?);
            }
            o.insert(format!("{from:#x}"), Value::Object(by));
        }
        Ok(Value::Object(o))
    };
    Ok(json!({"pending": side(pending)?, "queued": side(queued)?}))
}
