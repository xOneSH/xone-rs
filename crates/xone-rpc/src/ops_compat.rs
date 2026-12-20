//! Operator reads and knobs other clients serve under their own names.
//!
//! - `txpool_besuTransactions`, `txpool_besuStatistics`, `txpool_besuPendingTransactions` (Besu
//!   `TxPoolBesu*`): this pool does not record where a transaction came from or when, so
//!   `isReceivedFromLocalSource` is false, `addedToPoolAt` null and every transaction counts as remote.
//! - `net_localEnode`, `net_localAddress` (Nethermind), `net_enode`, `net_services` (Besu): they
//!   name the node and its endpoints, so they are served with the `admin` namespace only, never with
//!   the default `net` list.
//! - `admin_dataDir` (Nethermind), `admin_clearTxpool` (Reth: how many went), `admin_changeLogLevel`
//!   (Besu levels on the geth verbosity scale), `admin_startRPC`/`admin_stopRPC` (geth's older names
//!   of `startHTTP`/`stopHTTP`), `admin_isStateRootAvailable` (Nethermind).
//! - The `miner` namespace, off unless the API list names it: geth `miner_start`, `miner_stop`,
//!   `miner_setGasPrice` (the pool minimum tip), `miner_setGasLimit` (the producer gas ceiling) and
//!   Besu `miner_getMinGasPrice`, `miner_getMinPriorityFee`, `miner_setMinGasPrice`,
//!   `miner_setMinPriorityFee`, `miner_changeTargetGasLimit`. XDPoS writes the header extra data
//!   itself, so `miner_setExtra` and `miner_getExtraData` answer that they are not supported.

use crate::{
    json::tx_json,
    server::{Cost, Ctx, Registry},
    types::{parse_quantity, Params, RpcError, R},
};
use alloy_primitives::keccak256;
use serde_json::{json, Map, Value};

/// The most transactions `txpool_besuPendingTransactions` returns.
const MAX_PENDING_RESULTS: usize = 10_000;

pub fn register_txpool(r: &mut Registry) {
    r.add("txpool_besuStatistics", Cost::C0, |c, _| {
        let (p, qd) = c.be.pool.status();
        Ok(json!({
            "maxSize": c.be.pool.capacity(),
            "localCount": 0,
            "remoteCount": p.saturating_add(qd),
        }))
    });
    r.add("txpool_besuTransactions", Cost::C2, |c, _| {
        let (pending, queued) = c.be.pool.content();
        let all = pending.values().chain(queued.values()).flatten();
        Ok(Value::Array(
            all.map(|raw| {
                json!({
                    "hash": format!("{:#x}", xone_executor::tx::tx_hash(raw)),
                    "isReceivedFromLocalSource": false,
                    "addedToPoolAt": null,
                })
            })
            .collect(),
        ))
    });
    r.add(
        "txpool_besuPendingTransactions",
        Cost::C2,
        pending_transactions,
    );
}

/// Besu `txpool_besuPendingTransactions(numResults?, filter?)`: pending transactions, filtered on
/// `from`/`to` (`eq`; `to` also `action: "contract_creation"`) and `gas`, `gasPrice`, `value`,
/// `nonce` (`eq`, `gt`, `lt`).
fn pending_transactions(c: &Ctx, p: &Params) -> R {
    let limit = match p.opt(0) {
        None | Some(Value::Null) => MAX_PENDING_RESULTS,
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| RpcError::invalid_params("invalid numResults"))?,
        Some(Value::String(s)) => usize::try_from(parse_quantity(s)?).unwrap_or(usize::MAX),
        Some(_) => return Err(RpcError::invalid_params("invalid numResults")),
    }
    .min(MAX_PENDING_RESULTS);
    let filter = match p.opt(1) {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err(RpcError::invalid_params("invalid filter")),
    };
    for (k, v) in &filter {
        let ok_ops: &[&str] = match k.as_str() {
            "from" => &["eq"],
            "to" => &["eq", "action"],
            "gas" | "gasPrice" | "value" | "nonce" => &["eq", "gt", "lt"],
            _ => return Err(RpcError::invalid_params(format!("unknown field {k}"))),
        };
        let ops = v
            .as_object()
            .ok_or_else(|| RpcError::invalid_params(format!("invalid filter on {k}")))?;
        if let Some(op) = ops.keys().find(|o| !ok_ops.contains(&o.as_str())) {
            return Err(RpcError::invalid_params(format!(
                "operator {op} is not supported on {k}"
            )));
        }
    }
    let id = c.be.chain.spec().chain_id;
    let (pending, _) = c.be.pool.content();
    let mut out = Vec::new();
    for raw in pending.values().flatten() {
        if out.len() >= limit {
            break;
        }
        let t = tx_json(raw, id, None)?;
        if filter.iter().all(|(k, ops)| matches(&t, k, ops)) {
            out.push(t);
        }
    }
    Ok(Value::Array(out))
}

fn matches(t: &Value, field: &str, ops: &Value) -> bool {
    let num = |v: &Value| v.as_str().and_then(crate::types::parse_u256_hex);
    let have = &t[field];
    ops.as_object()
        .into_iter()
        .flatten()
        .all(|(op, want)| match op.as_str() {
            "action" => want.as_str() == Some("contract_creation") && have.is_null(),
            _ if field == "from" || field == "to" => {
                let lc = |v: &Value| v.as_str().map(str::to_ascii_lowercase);
                lc(have).is_some() && lc(have) == lc(want)
            }
            "eq" => num(have).is_some() && num(have) == num(want),
            "gt" => matches!((num(have), num(want)), (Some(h), Some(w)) if h > w),
            "lt" => matches!((num(have), num(want)), (Some(h), Some(w)) if h < w),
            _ => false,
        })
}

/// `scheme://host:port/...` as `(host, port)`.
fn host_port(url: &str) -> Option<(String, String)> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let auth = rest.split('/').next()?.rsplit('@').next()?;
    let (h, port) = auth.rsplit_once(':')?;
    Some((h.trim_matches(['[', ']']).to_owned(), port.to_owned()))
}

pub fn register_admin(r: &mut Registry) {
    r.add("net_localEnode", Cost::C0, |c, _| {
        Ok(json!(c.be.net.node_info().enode))
    });
    r.add("net_enode", Cost::C0, |c, _| {
        let n = c.be.net.node_info();
        if n.listener_port == 0 {
            return Err(RpcError::server(
                "P2P has been disabled. This functionality is not available",
            ));
        }
        Ok(json!(n.enode))
    });
    r.add("net_localAddress", Cost::C0, |c, _| {
        let id = c.be.net.node_info().id;
        // the node id is the uncompressed public key without its 0x04 prefix
        let digits = id.strip_prefix("0x").unwrap_or(&id);
        let key = Some(digits)
            .filter(|d| crate::types::all_hex(d))
            .and_then(|d| alloy_primitives::hex::decode(d).ok())
            .filter(|k| k.len() == 64)
            .ok_or_else(|| RpcError::server("node id is not a public key"))?;
        Ok(json!(format!(
            "{:#x}",
            alloy_primitives::Address::from_slice(&keccak256(&key)[12..])
        )))
    });
    r.add("net_services", Cost::C0, |c, _| {
        let (http, ws) = c.be.net.rpc_endpoints();
        let n = c.be.net.node_info();
        let mut m = Map::new();
        for (name, url) in [("jsonrpc", http), ("ws", ws)] {
            if let Some((host, port)) = url.as_deref().and_then(host_port) {
                m.insert(name.into(), json!({"host": host, "port": port}));
            }
        }
        if n.listener_port != 0 {
            m.insert(
                "p2p".into(),
                json!({"host": n.ip, "port": n.listener_port.to_string()}),
            );
        }
        Ok(Value::Object(m))
    });
    r.add("admin_dataDir", Cost::C0, |c, _| {
        Ok(json!(c.be.net.datadir()?))
    });
    r.add("admin_clearTxpool", Cost::C1, |c, _| {
        let (_, removed) = c.be.pool.clear(None).map_err(RpcError::server)?;
        Ok(json!(removed))
    });
    r.add("admin_changeLogLevel", Cost::C0, change_log_level);
    r.add("admin_isStateRootAvailable", Cost::C1, |c, p| {
        let h = crate::eth::header_of(c, p.block_ref_or_latest(0)?)?.ok_or_else(|| {
            RpcError::server("Unable to find block. Unable to know state root to verify.")
        })?;
        Ok(json!(c.be.state.state(h.hash(), &mut |_| {}).is_ok()))
    });
}

/// Besu `admin_changeLogLevel(level, filters?)`: OFF, FATAL, ERROR, WARN, INFO, DEBUG, TRACE, ALL
/// on the geth scale (0 silent .. 5 trace); with filters, the level of those modules only.
fn change_log_level(c: &Ctx, p: &Params) -> R {
    let lvl = match p.str(0)?.to_ascii_uppercase().as_str() {
        "OFF" => 0u8,
        "FATAL" | "ERROR" => 1,
        "WARN" => 2,
        "INFO" => 3,
        "DEBUG" => 4,
        "TRACE" | "ALL" => 5,
        _ => return Err(RpcError::invalid_params("Invalid log level")),
    };
    match p.opt(1) {
        None | Some(Value::Null) => c.be.net.set_log_verbosity(lvl)?,
        Some(Value::Array(fs)) => {
            let pat = fs
                .iter()
                .map(|f| f.as_str().map(|f| format!("{f}={lvl}")))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| RpcError::invalid_params("invalid log filter"))?
                .join(",");
            c.be.net.set_log_vmodule(&pat)?;
        }
        Some(_) => return Err(RpcError::invalid_params("invalid log filter")),
    }
    Ok(Value::Null)
}

fn tip_arg(p: &Params) -> Result<u64, RpcError> {
    match p.opt(0) {
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| RpcError::invalid_params("invalid value")),
        _ => parse_quantity(p.str(0)?),
    }
}

pub fn register_miner(r: &mut Registry) {
    r.add("miner_start", Cost::C0, |c, _| {
        Ok(json!(c.be.net.miner_start()?))
    });
    r.add("miner_stop", Cost::C0, |c, _| {
        Ok(json!(c.be.net.miner_stop()?))
    });
    let set_tip = |c: &Ctx, p: &Params| -> R {
        c.be.pool
            .set_min_tip(tip_arg(p)?, false)
            .map_err(RpcError::server)?;
        Ok(json!(true))
    };
    r.add("miner_setGasPrice", Cost::C1, set_tip);
    r.add("miner_setMinGasPrice", Cost::C1, set_tip);
    r.add("miner_setMinPriorityFee", Cost::C1, set_tip);
    let get_tip = |c: &Ctx, _: &Params| -> R {
        c.be.pool
            .min_tip()
            .map(|t| json!(format!("{t:#x}")))
            .ok_or_else(|| RpcError::server("not served by this node"))
    };
    r.add("miner_getMinGasPrice", Cost::C0, get_tip);
    r.add("miner_getMinPriorityFee", Cost::C0, get_tip);
    r.add("miner_setGasLimit", Cost::C0, |c, p| {
        c.be.net.set_gas_ceil(tip_arg(p)?)?;
        Ok(json!(true))
    });
    r.add("miner_changeTargetGasLimit", Cost::C0, |c, p| {
        let t = tip_arg(p)?;
        c.be.net.set_gas_ceil(t)?;
        c.be.net.set_gas_floor(t)?;
        Ok(Value::Null)
    });
    let no_extra = |_: &Ctx, _: &Params| -> R {
        Err(RpcError::server(
            "not supported: XDPoS writes the header extra data",
        ))
    };
    r.add("miner_setExtra", Cost::C0, no_extra);
    // Besu's name for it
    r.add("miner_setExtraData", Cost::C0, no_extra);
    r.add("miner_getExtraData", Cost::C0, no_extra);
    // XDC-geth `miner_setEtherbase`: the XDPoS coinbase is the address of the signing key.
    r.add("miner_setEtherbase", Cost::C0, |_, _| {
        Err(RpcError::server(
            "not supported: the XDPoS coinbase is the signing key's address",
        ))
    });
}
