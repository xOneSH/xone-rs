//! The `parity_*` reads Nethermind and Erigon still serve: `parity_getBlockReceipts`,
//! `parity_listStorageKeys`, `parity_pendingTransactions`, `parity_netPeers` and `parity_enode`.
//! The engine-signer methods are not served: this node holds no RPC keys. Served only when the API
//! list names `parity`.

use crate::{
    json::{h256, hex, tx_json},
    server::{Cost, Ctx, Registry},
    types::{Params, RpcError, R},
};
use alloy_primitives::{keccak256, B256};
use serde_json::{json, Value};

/// The most keys one `parity_listStorageKeys` answer carries.
pub const MAX_STORAGE_KEYS: u64 = 10_000;

pub fn register(r: &mut Registry) {
    r.add(
        "parity_getBlockReceipts",
        Cost::C2,
        crate::eth::block_receipts,
    );
    r.add("parity_listStorageKeys", Cost::C2, list_storage_keys);
    r.add("parity_pendingTransactions", Cost::C2, pending_transactions);
    r.add("parity_netPeers", Cost::C1, net_peers);
    r.add("parity_enode", Cost::C0, |c, _| {
        Ok(json!(c.be.net.node_info().enode))
    });
}

/// `parity_listStorageKeys(address, count, offset, block)`: up to `count` storage keys of the
/// account at the block, in the store's order (by hashed key), after the key `offset`. A key
/// whose preimage the node holds is given as the slot; otherwise as its keccak hash.
fn list_storage_keys(c: &Ctx, p: &Params) -> R {
    let address = p.address(0)?;
    let count = p
        .opt(1)
        .and_then(|v| {
            v.as_u64().or_else(|| {
                v.as_str()
                    .and_then(|s| crate::types::parse_quantity(s).ok())
            })
        })
        .ok_or_else(|| RpcError::invalid_params("invalid argument 1: expected a count"))?;
    if count > MAX_STORAGE_KEYS {
        return Err(RpcError::invalid_params(format!(
            "at most {MAX_STORAGE_KEYS} keys per request"
        )));
    }
    let after = match p.opt(2) {
        None | Some(Value::Null) => None,
        Some(_) => Some(keccak256(p.bytes(2)?)),
    };
    let block = crate::eth::block_of(c, p.block_ref_or_latest(3)?)?
        .ok_or_else(|| RpcError::server("block not found"))?
        .hash;
    let mut start = after.unwrap_or(B256::ZERO);
    let mut out = Vec::new();
    while u64::try_from(out.len()).is_ok_and(|l| l < count) {
        let page =
            c.be.chain
                .storage_page(block, u64::MAX, address, start, 256, c.cancel)?;
        for (hashed, key, _) in &page.storage {
            if Some(*hashed) == after || u64::try_from(out.len()).is_ok_and(|l| l >= count) {
                continue;
            }
            out.push(h256(key.unwrap_or(*hashed)));
        }
        match page.next {
            Some(n) if n != start => start = n,
            _ => break,
        }
    }
    Ok(Value::Array(out))
}

/// Nethermind `parity_pendingTransactions(address?)`: the pool's pending transactions (of one
/// sender when given), each as `eth_getTransactionByHash` plus `raw`.
fn pending_transactions(c: &Ctx, p: &Params) -> R {
    let only = match p.opt(0) {
        None | Some(Value::Null) => None,
        Some(_) => Some(p.address(0)?),
    };
    let id = c.be.chain.spec().chain_id;
    let (pending, _) = c.be.pool.content();
    let mut out = Vec::new();
    for (from, txs) in &pending {
        if only.is_some_and(|a| a != *from) {
            continue;
        }
        for raw in txs {
            let mut t = tx_json(raw, id, None)?;
            t["raw"] = hex(raw);
            out.push(t);
        }
    }
    Ok(Value::Array(out))
}

/// Nethermind `parity_netPeers`: `{active, connected, max, peers}`; `max` is not reported here.
fn net_peers(c: &Ctx, _: &Params) -> R {
    let peers = c.be.net.peers();
    let list: Vec<Value> = peers
        .iter()
        .map(|p| {
            let mut protocols = serde_json::Map::new();
            if p.eth_version > 0 {
                protocols.insert("eth".into(), json!({"version": p.eth_version}));
            }
            json!({
                "id": p.id, "name": p.name, "caps": p.caps,
                "network": {"remoteAddress": p.remote, "localAddress": Value::Null},
                "protocols": protocols,
            })
        })
        .collect();
    let active = peers.iter().filter(|p| p.eth_version > 0).count();
    Ok(json!({"active": active, "connected": peers.len(), "max": Value::Null, "peers": list}))
}
