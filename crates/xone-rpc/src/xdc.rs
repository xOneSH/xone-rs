//! The `xdc` namespace of geth-XDC (`eth/backend.go`, `ethapi.NewBlockChainAPI` registered a second time
//! under `xdc`, refs XDPoSChain #894): every `BlockChainAPI` method that this node serves
//! under `eth_` answers also under `xdc_`, through the one table below (the handlers move, they are not
//! copied), and `getStateHealStatus` (`internal/ethapi/api_xdc.go:643`) under `xdc_` and `eth_`.

use crate::{
    server::{Cost, Ctx, Registry},
    types::{Params, RpcError, R},
};
use alloy_primitives::{Address, B256};
use serde_json::{json, Value};
use xone_primitives::WideBalance;
use xone_sync::bootstrap::retention::Class;

/// The most accounts one `xdc_getBalanceChanges` answer reads.
pub const MAX_BALANCE_CHANGES: usize = 100_000;

/// `(xdc name, eth twin)`: the methods of the oracle `BlockChainAPI` that xOne serves. The transaction,
/// filter and gas-price methods are other services in geth and stay `eth_` only.
const ALIASES: &[(&str, &str)] = &[
    ("xdc_chainId", "eth_chainId"),
    ("xdc_blockNumber", "eth_blockNumber"),
    ("xdc_getBalance", "eth_getBalance"),
    ("xdc_getCode", "eth_getCode"),
    ("xdc_getStorageAt", "eth_getStorageAt"),
    ("xdc_getBlockByNumber", "eth_getBlockByNumber"),
    ("xdc_getBlockByHash", "eth_getBlockByHash"),
    ("xdc_getBlockReceipts", "eth_getBlockReceipts"),
    (
        "xdc_getUncleCountByBlockNumber",
        "eth_getUncleCountByBlockNumber",
    ),
    (
        "xdc_getUncleCountByBlockHash",
        "eth_getUncleCountByBlockHash",
    ),
    ("xdc_call", "eth_call"),
    ("xdc_estimateGas", "eth_estimateGas"),
    ("xdc_getBlockSignersByHash", "eth_getBlockSignersByHash"),
    ("xdc_getBlockSignersByNumber", "eth_getBlockSignersByNumber"),
    ("xdc_getBlockFinalityByHash", "eth_getBlockFinalityByHash"),
    (
        "xdc_getBlockFinalityByNumber",
        "eth_getBlockFinalityByNumber",
    ),
    ("xdc_getMasternodes", "eth_getMasternodes"),
    ("xdc_getCandidateStatus", "eth_getCandidateStatus"),
    ("xdc_getCandidates", "eth_getCandidates"),
    ("xdc_getAccountInfo", "eth_getAccountInfo"),
    ("xdc_getAccountWithProof", "eth_getAccountWithProof"),
    ("xdc_getLogsWithProof", "eth_getLogsWithProof"),
    ("xdc_getFilterLogsWithProof", "eth_getFilterLogsWithProof"),
    (
        "xdc_getFilterChangesWithProof",
        "eth_getFilterChangesWithProof",
    ),
    ("xdc_getCheckpointFromEpoch", "eth_getCheckpointFromEpoch"),
    ("xdc_getStorageValues", "eth_getStorageValues"),
    (
        "xdc_getTransactionAndReceiptProof",
        "eth_getTransactionAndReceiptProof",
    ),
    ("xdc_getRewardByHash", "eth_getRewardByHash"),
    ("xdc_getStakerROI", "eth_getStakerROI"),
    ("xdc_getStakerROIMasternode", "eth_getStakerROIMasternode"),
    // the rest of geth-XDC `BlockChainAPI` (xdc.24 `internal/ethapi/api.go`)
    ("xdc_config", "eth_config"),
    ("xdc_capabilities", "eth_capabilities"),
    ("xdc_createAccessList", "eth_createAccessList"),
    ("xdc_getHeaderByHash", "eth_getHeaderByHash"),
    ("xdc_getHeaderByNumber", "eth_getHeaderByNumber"),
    ("xdc_getProof", "eth_getProof"),
    (
        "xdc_getUncleByBlockHashAndIndex",
        "eth_getUncleByBlockHashAndIndex",
    ),
    (
        "xdc_getUncleByBlockNumberAndIndex",
        "eth_getUncleByBlockNumberAndIndex",
    ),
    ("xdc_simulateV1", "eth_simulateV1"),
];

pub fn register(r: &mut Registry) {
    let mut tmp = Registry::default();
    crate::eth::register(&mut tmp);
    crate::xdc_ext::register(&mut tmp);
    for (x, e) in ALIASES {
        if let Some(entry) = tmp.take(e) {
            r.put(x, entry);
        }
    }
    r.add("xdc_getStateHealStatus", Cost::C0, heal_status);
    r.add("xdc_getBalanceChanges", Cost::C2, balance_changes);
    r.add("xdc_pqPolicy", Cost::C0, pq_policy);
    r.add(
        "xdc_getBlockExecutionOutcomes",
        Cost::C3,
        execution_outcomes,
    );
}

/// `xdc_pqPolicy()` (an xOne extension): the chain PQ policy row of the genesis (`xonePqPolicy`)
/// as the node checked it at start, with its `policyHash` and the current head; null when the chain
/// has no row. Nothing is read from state.
fn pq_policy(c: &Ctx, _: &Params) -> R {
    let head = c.be.chain.head().0;
    Ok(match c.be.chain.spec().pq_policy() {
        None => Value::Null,
        Some(p) => {
            let mut v = p.to_json();
            v["head"] = json!(head);
            v["schedule"] = crate::pq_json::pq_schedule_view(c.be.chain.spec());
            v
        }
    })
}

/// The most blocks one `xdc_getBlockExecutionOutcomes` answer covers.
pub const MAX_OUTCOME_BLOCKS: u64 = 32;
/// The most account and storage changes, over all its blocks, one answer carries.
pub const MAX_OUTCOME_CHANGES: usize = 20_000;

/// `xdc_getBlockExecutionOutcomes(from, to)` (an xOne extension, version 1): for each
/// canonical block of `from..=to` (at most [`MAX_OUTCOME_BLOCKS`]), what its execution committed:
/// the block identifiers, its receipts (as `eth_getBlockReceipts`), every account it wrote with its
/// state after the block (`null`: deleted) and every storage slot it wrote with its new value.
/// It is the outcome the import committed, read from the block's stored record: nothing is
/// executed or written. More than [`MAX_OUTCOME_CHANGES`] changes, a block outside the retained
/// window or a cancelled request is an error, never a partial answer.
fn execution_outcomes(c: &Ctx, p: &Params) -> R {
    let (from, to) = (p.number_or_latest(0)?, p.number_or_latest(1)?);
    if from > to {
        return Err(RpcError::invalid_params("from is above to"));
    }
    if to - from >= MAX_OUTCOME_BLOCKS {
        return Err(RpcError::invalid_params(format!(
            "at most {MAX_OUTCOME_BLOCKS} blocks per request"
        )));
    }
    if to > c.be.chain.head().0 {
        return Err(RpcError::server(format!("block {to} is above the head")));
    }
    let mut blocks = Vec::new();
    let mut total = 0usize;
    for n in from..=to {
        if c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        c.be.chain.history(Class::State, n)?;
        let hash =
            c.be.chain
                .hash_by_number(n)
                .ok_or_else(|| RpcError::server(format!("block {n} not found")))?;
        let diff = c.be.chain.block_diff(hash).ok_or_else(|| {
            RpcError::server(format!(
                "the execution outcome of block {n} is not retained"
            ))
        })?;
        total = total.saturating_add(diff.accounts.len() + diff.storage.len());
        if total > MAX_OUTCOME_CHANGES {
            return Err(RpcError::server(format!(
                "blocks {from}..{n} hold more than {MAX_OUTCOME_CHANGES} changes; ask a smaller range"
            )));
        }
        let b =
            c.be.chain
                .block(hash)
                .ok_or_else(|| RpcError::server(format!("block {n} not found")))?;
        let receipts = crate::eth::receipts_json(c, &b)?;
        let accounts: Vec<Value> = diff
            .accounts
            .iter()
            .map(|(a, x)| {
                json!({
                    "address": a,
                    "after": x.as_ref().map(|x| json!({
                        "nonce": format!("{:#x}", x.nonce),
                        "balance": crate::json::wide_q(&x.balance),
                        "codeHash": x.code_hash,
                        "storageRoot": x.storage_root,
                    })),
                })
            })
            .collect();
        let storage: Vec<Value> = diff
            .storage
            .iter()
            .map(|((a, k), v)| json!({"address": a, "slot": k, "after": B256::from(v.to_be_bytes::<32>())}))
            .collect();
        blocks.push(json!({
            "blockHash": hash,
            "blockNumber": format!("{n:#x}"),
            "parentHash": b.header.parent_hash,
            "stateRoot": b.header.state_root,
            "gasUsed": format!("{:#x}", b.header.gas_used),
            "receipts": receipts,
            "accountChanges": accounts,
            "storageChanges": storage,
        }));
    }
    Ok(json!({"version": 1, "blocks": blocks}))
}

/// One account whose balance block `n` changed: `(address, before, after)`, `None` for no account.
pub(crate) type BalanceChange = (Address, Option<WideBalance>, Option<WideBalance>);

/// The balance changes of block `hash` (number `n`) against its parent's state, from the block's
/// state diff, with the header. Shared by `xdc_getBalanceChanges` and `erigon_getBalanceChangesInBlock`.
pub(crate) fn balance_diff(
    c: &Ctx,
    n: u64,
    hash: B256,
) -> Result<(xone_primitives::Header, Vec<BalanceChange>), RpcError> {
    if n == 0 {
        return Err(RpcError::invalid_params("block 0 has no parent state"));
    }
    let header =
        c.be.chain
            .header(hash)
            .ok_or_else(|| RpcError::server("header not found"))?;
    c.be.chain.history(Class::State, n - 1)?;
    // the parent state first: outside the window the diff is empty and must not read as "none"
    c.be.state.query(header.parent_hash, |_| ())?;
    let touched =
        c.be.chain
            .touched_accounts(hash)
            .ok_or_else(|| RpcError::server("balance changes are not served by this backend"))?;
    if touched.len() > MAX_BALANCE_CHANGES {
        return Err(RpcError::server(format!(
            "block {n} wrote {} accounts, above the limit of {MAX_BALANCE_CHANGES}",
            touched.len()
        )));
    }
    let read = |b| {
        c.be.state.query(b, |s| {
            touched
                .iter()
                .map(|a| s.account(*a).map(|x| x.balance))
                .collect::<Vec<_>>()
        })
    };
    let (before, after) = (read(header.parent_hash)?, read(hash)?);
    let changes = touched
        .into_iter()
        .zip(before.into_iter().zip(after))
        .filter(|(_, (b, a))| b != a)
        .map(|(addr, (b, a))| (addr, b, a))
        .collect();
    Ok((header, changes))
}

/// `xdc_getBalanceChanges(block)` (an xOne extension): every account whose balance or
/// existence block `block` changed, from the block's state diff, with its balance on the parent's
/// post-state and on the block's. Transfers, fees, rewards, contract creation, self-destruct and
/// system writes are all in the diff; a write the block reverted leaves the balance equal and is
/// not listed. Both states must be in the retained window, else the typed history error.
fn balance_changes(c: &Ctx, p: &Params) -> R {
    let (n, hash) = crate::eth::state_block(c, p, 0)?;
    let (header, diff) = balance_diff(c, n, hash)?;
    let zero = WideBalance::default();
    let changes: Vec<Value> = diff
        .iter()
        .map(|(addr, b, a)| {
            json!({
                "address": addr,
                "before": crate::json::wide_q(b.as_ref().unwrap_or(&zero)),
                "after": crate::json::wide_q(a.as_ref().unwrap_or(&zero)),
                "created": b.is_none() && a.is_some(),
                "deleted": b.is_some() && a.is_none(),
            })
        })
        .collect();
    Ok(json!({
        "blockHash": hash,
        "blockNumber": format!("{n:#x}"),
        "parentHash": header.parent_hash,
        "changes": changes,
    }))
}

/// `eth_getStateHealStatus`: the same method under `eth`.
pub fn register_eth_heal(r: &mut Registry) {
    r.add("eth_getStateHealStatus", Cost::C0, heal_status);
}

/// The oracle's answer when no heal runs (`GetStateHealStatus`, `SnapHealStatus() == nil`). The node
/// serves RPC after its state is complete; `ponytail:` a live answer needs the snap client's counters
/// published to the RPC backend while it heals.
fn heal_status(_: &Ctx, _: &Params) -> R {
    Ok(json!({
        "enabled": false, "inProgress": false, "mode": "snap-heal", "targetRoot": "",
        "trienodePending": 0, "bytecodePending": 0, "healStartUnix": 0, "lastError": "",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn get_account_with_proof_is_aliased() {
        assert!(ALIASES
            .iter()
            .any(|&(x, e)| { x == "xdc_getAccountWithProof" && e == "eth_getAccountWithProof" }));
        assert!(ALIASES
            .iter()
            .any(|&(x, e)| { x == "xdc_getLogsWithProof" && e == "eth_getLogsWithProof" }));
    }
}
