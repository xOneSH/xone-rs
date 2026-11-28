//! Database and maintenance methods of Nethermind, geth, Besu and Reth (#2281).
//!
//! - `debug_config` (Nethermind): every configured fork, see [`crate::eth::config_forks`].
//! - `debug_getChainLevel(number)` (Nethermind): the canonical block and the side blocks held at a
//!   height.
//! - `debug_getFromDb(dbName, key)` (Nethermind): a raw read of one of the node's MDBX tables, as
//!   `debug_dbGet`; `null` when absent.
//! - `debug_deleteChainSlice(startNumber, force?)` (Nethermind): rewinds the head to
//!   `startNumber - 1`, only while block processing is paused (`admin_pauseBlockProcessing`) and
//!   the node produces no blocks, as Nethermind requires paused processing. `force` is accepted; the
//!   rewind's own floor checks always apply.
//! - Refused with the reason: the methods whose model this node does not have (see `refusals`).

use crate::{
    server::{Cost, Ctx, Registry},
    types::{Params, RpcError, R},
};
use serde_json::{json, Value};

/// Nethermind `ErrorCodes.ResourceNotFound` / `ResourceUnavailable`.
const RESOURCE_NOT_FOUND: i64 = -32001;
const RESOURCE_UNAVAILABLE: i64 = -32002;

fn refuse(r: &mut Registry, name: &'static str, why: &'static str) {
    r.add(name, Cost::C0, move |_, _| {
        Err(RpcError::server(format!("{name} is not supported: {why}")))
    });
}

/// A Nethermind `long` parameter: a JSON number (negatives kept for its own error) or a hex
/// quantity.
fn long(p: &Params, i: usize) -> Result<i128, RpcError> {
    match p.opt(i) {
        Some(Value::Number(n)) => n
            .as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from))
            .ok_or_else(|| RpcError::invalid_params("expected an integer")),
        Some(Value::String(s)) => crate::types::parse_quantity(s).map(i128::from),
        _ => Err(RpcError::invalid_params("expected an integer")),
    }
}

fn get_chain_level(c: &Ctx, p: &Params) -> R {
    let n = long(p, 0)?;
    let Ok(number) = u64::try_from(n) else {
        return Err(RpcError::invalid_params(format!(
            "Chain level must be non-negative (got {n})"
        )));
    };
    let Some(level) = c.be.chain.chain_level(number)? else {
        return Err(RpcError::new(
            RESOURCE_NOT_FOUND,
            format!("Chain level {number} does not exist"),
        ));
    };
    let finalized = c.be.chain.finalized();
    let infos: Vec<Value> = level
        .iter()
        .map(|b| {
            json!({
                "blockHash": crate::json::h256(b.hash),
                "totalDifficulty": b.total_difficulty.map_or(Value::Null, |d| json!(format!("{d:#x}"))),
                "wasProcessed": b.processed,
                "isFinalized": b.canonical && finalized.is_some_and(|f| number <= f),
            })
        })
        .collect();
    Ok(json!({
        "blockInfos": infos,
        "hasBlockOnMainChain": level.iter().any(|b| b.canonical),
    }))
}

fn get_from_db(c: &Ctx, p: &Params) -> R {
    let table = p.str(0)?;
    let key = p.bytes(1)?;
    Ok(c.be
        .chain
        .db_get(table, &key)?
        .map_or(Value::Null, |b| crate::json::hex(&b)))
}

fn delete_chain_slice(c: &Ctx, p: &Params) -> R {
    let start = long(p, 0)?;
    let _force = p.bool_or(1, false)?;
    let Some(start) = u64::try_from(start).ok().filter(|s| *s > 0) else {
        return Err(RpcError::invalid_params(format!(
            "startNumber must be positive (got {start})"
        )));
    };
    let head = c.be.chain.head().0;
    if start > head {
        return Err(RpcError::invalid_params(format!(
            "startNumber {start} is above the head {head}"
        )));
    }
    if !c.be.net.block_processing_paused().unwrap_or(false) {
        return Err(RpcError::new(
            RESOURCE_UNAVAILABLE,
            "block processing must be paused first (admin_pauseBlockProcessing)",
        ));
    }
    c.be.chain.set_head(start - 1)?;
    let deleted = head - (start - 1);
    Ok(json!(deleted))
}

pub fn register_debug(r: &mut Registry) {
    r.add("debug_config", Cost::C0, |c, _| {
        Ok(crate::eth::config_forks(c))
    });
    r.add("debug_getChainLevel", Cost::C1, get_chain_level);
    r.add("debug_getFromDb", Cost::C1, get_from_db);
    r.add("debug_deleteChainSlice", Cost::C1, delete_chain_slice);
    refuse(
        r,
        "debug_insertReceipts",
        "receipts are written by block import and history backfill only",
    );
    refuse(
        r,
        "debug_migrateReceipts",
        "receipts are stored in one format, so there is nothing to migrate",
    );
    refuse(
        r,
        "debug_replayBadBlock",
        "it replays build-time details (reverted transactions, block access list) that only geth's builder records; debug_traceBadBlock re-executes a stored bad block",
    );
    refuse(
        r,
        "debug_replayBlock",
        "Besu registers no implementation either",
    );
    refuse(
        r,
        "debug_resyncWorldState",
        "a state resync is a fresh datadir with --syncmode snap",
    );
    refuse(
        r,
        "debug_sync",
        "the follower takes its target from peers, and on post-merge Ethereum networks from the consensus client",
    );
}

pub fn register_eth(r: &mut Registry) {
    refuse(r, "eth_snapshot", "Nethermind does not implement it either");
}

pub fn register_parity(r: &mut Registry) {
    for n in [
        "parity_setEngineSigner",
        "parity_setEngineSignerSecret",
        "parity_clearEngineSigner",
    ] {
        refuse(
            r,
            n,
            "no key material is accepted over RPC; signer keys are managed by the admin_*ValidatorKey methods",
        );
    }
}

pub fn register_reth(r: &mut Registry) {
    refuse(
        r,
        "reth_getBlockExecutionOutcome",
        "the answer is reth's serialized BundleState; debug_traceBlockByNumber with prestateTracer diffMode gives the state changes",
    );
    refuse(r, "reth_jit", "this node has no JIT backend");
}
