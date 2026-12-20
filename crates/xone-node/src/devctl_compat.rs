//! Anvil and Hardhat names for the `--dev` controls. Only the dev registry has them.
//!
//! - Aliases of existing controls: `anvil_setAutomine`, `anvil_increaseTime`,
//!   `anvil_setNextBlockTimestamp`, `anvil_snapshot`, `anvil_revert`, `hardhat_reset`,
//!   `hardhat_dropTransaction` and `hardhat_dropAllTransactions`.
//! - New controls: `anvil_mine` / `hardhat_mine` (blocks; no interval), `anvil_getAutomine` /
//!   `hardhat_getAutomine`, `anvil_removePoolTransactions`, `anvil_setTime` / `evm_setTime` (forward only),
//!   `anvil_getGenesisTime`, `anvil_getIntervalMining`, `anvil_rollback`, `anvil_metadata` /
//!   `hardhat_metadata`, `anvil_nodeInfo`, `anvil_setMinGasPrice` / `hardhat_setMinGasPrice` and
//!   `anvil_setBlockGasLimit` / `evm_setBlockGasLimit`.
//! - Refused with a reason, since an XDPoS dev chain fixes them at start:
//!   `anvil_setCoinbase`/`hardhat_setCoinbase` (the validator key),
//!   `anvil_setChainId`, `anvil_setIntervalMining`/`evm_setIntervalMining` (`--dev.period`) and
//!   `anvil_setNextBlockBaseFeePerGas`/`hardhat_setNextBlockBaseFeePerGas`.

use crate::devctl::{count, mine, quantity, DevControl};
use alloy_primitives::{keccak256, U256};
use serde_json::{json, Map, Value};
use std::sync::Arc;
use std::time::Duration;
use xone_rpc::{
    server::{Cost, Ctx, Handler, Registry},
    types::{Params, RpcError, R},
};

/// Serves `from`'s handler under `to` as well.
pub(crate) fn alias(reg: &mut Registry, from: &'static str, to: &[&'static str]) {
    let Some((cost, h)) = reg.take(from) else {
        return;
    };
    let h: Arc<Handler> = Arc::new(h);
    for name in to.iter().copied().chain([from]) {
        let h = h.clone();
        reg.put(name, (cost, Box::new(move |c: &Ctx, p: &Params| h(c, p))));
    }
}

fn wall() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn refuse(what: &'static str) -> impl Fn(&Ctx, &Params) -> R + Send + Sync + 'static {
    move |_, _| {
        Err(RpcError::server(format!(
            "not supported on an XDPoS dev chain: {what}"
        )))
    }
}

fn many(
    reg: &mut Registry,
    names: &[&'static str],
    cost: Cost,
    f: impl Fn(&Ctx, &Params) -> R + Send + Sync + 'static,
) {
    let f = Arc::new(f);
    for n in names {
        let f = f.clone();
        reg.add(n, cost, move |c, p| f(c, p));
    }
}

/// `anvil_metadata`: the instance id is fixed for the life of the process.
fn metadata(c: &Ctx, d: &DevControl, instance: alloy_primitives::B256, snapshots: bool) -> R {
    let (n, h) = c.be.chain.head();
    let mut m = json!({
        "clientVersion": format!("xone/v{}", env!("CARGO_PKG_VERSION")),
        "chainId": c.be.chain.spec().chain_id,
        "instanceId": format!("{instance:#x}"),
        "latestBlockNumber": n,
        "latestBlockHash": format!("{h:#x}"),
        "forkedNetwork": null,
    });
    if snapshots {
        let s: Map<String, Value> = d
            .snapshots()
            .into_iter()
            .map(|(id, (n, h))| (id.to_string(), json!([n, format!("{h:#x}")])))
            .collect();
        m["snapshots"] = Value::Object(s);
    }
    Ok(m)
}

pub fn register(reg: &mut Registry, dev: &Arc<DevControl>) {
    alias(reg, "evm_setAutomine", &["anvil_setAutomine"]);
    alias(reg, "evm_increaseTime", &["anvil_increaseTime"]);
    alias(
        reg,
        "evm_setNextBlockTimestamp",
        &["anvil_setNextBlockTimestamp"],
    );
    alias(reg, "evm_snapshot", &["anvil_snapshot"]);
    alias(reg, "evm_revert", &["anvil_revert"]);
    alias(reg, "anvil_reset", &["hardhat_reset"]);
    alias(reg, "anvil_dropTransaction", &["hardhat_dropTransaction"]);
    alias(
        reg,
        "anvil_dropAllTransactions",
        &["hardhat_dropAllTransactions"],
    );

    let d = dev.clone();
    many(
        reg,
        &["anvil_mine", "hardhat_mine"],
        Cost::C3,
        move |c, p| {
            if p.opt(1)
                .is_some_and(|v| !v.is_null() && quantity(Some(v)).is_ok_and(|i| i != 0))
            {
                return Err(RpcError::invalid_params(
                "an interval between mined blocks is not supported; use evm_increaseTime between calls",
            ));
            }
            let n = match p.opt(0) {
                None | Some(Value::Null) => 1,
                v => count(v)?,
            };
            mine(&d, c, n)?;
            Ok(Value::Null)
        },
    );
    let d = dev.clone();
    many(
        reg,
        &["anvil_getAutomine", "hardhat_getAutomine"],
        Cost::C0,
        move |_, _| Ok(json!(d.automine())),
    );
    let d = dev.clone();
    reg.add("anvil_removePoolTransactions", Cost::C1, move |_, p| {
        let who = p.address(0)?;
        let pool = d.pool().ok_or_else(|| RpcError::internal("no pool"))?;
        for raw in pool.raws_of(who) {
            pool.dev_drop(xone_executor::tx::tx_hash(&raw))
                .map_err(RpcError::internal)?;
        }
        Ok(Value::Null)
    });
    let d = dev.clone();
    many(
        reg,
        &["anvil_setTime", "evm_setTime"],
        Cost::C0,
        move |_, p| {
            let ts = quantity(p.opt(0))?;
            Ok(json!(d
                .set_time(ts, wall())
                .map_err(RpcError::invalid_params)?))
        },
    );
    reg.add("anvil_getGenesisTime", Cost::C0, |c, _| {
        c.be.chain
            .hash_by_number(0)
            .and_then(|h| c.be.chain.header(h))
            .map(|h| json!(h.timestamp))
            .ok_or_else(|| RpcError::internal("no genesis"))
    });
    let d = dev.clone();
    reg.add("anvil_getIntervalMining", Cost::C0, move |_, _| {
        Ok(json!(d.min_gap()))
    });
    let d = dev.clone();
    reg.add("anvil_rollback", Cost::C3, move |c, p| {
        let depth = match p.opt(0) {
            None | Some(Value::Null) => 1,
            v => quantity(v)?,
        };
        let (n, _) = c.be.chain.head();
        let to = n
            .checked_sub(depth)
            .ok_or_else(|| RpcError::invalid_params(format!("depth {depth} is past genesis")))?;
        let hash =
            c.be.chain
                .hash_by_number(to)
                .ok_or_else(|| RpcError::internal(format!("no block {to}")))?;
        d.rewind_to((to, hash), Duration::from_secs(30), c.cancel)
            .map_err(RpcError::invalid_params)?;
        Ok(Value::Null)
    });
    let instance = keccak256(format!("{}-{}", std::process::id(), wall()));
    let d = dev.clone();
    reg.add("anvil_metadata", Cost::C0, move |c, _| {
        metadata(c, &d, instance, true)
    });
    let d = dev.clone();
    reg.add("hardhat_metadata", Cost::C0, move |c, _| {
        metadata(c, &d, instance, false)
    });
    reg.add("anvil_nodeInfo", Cost::C0, |c, _| {
        let (n, h) = c.be.chain.head();
        let head =
            c.be.chain
                .header(h)
                .ok_or_else(|| RpcError::internal("no head"))?;
        Ok(json!({
            "currentBlockNumber": n,
            "currentBlockTimestamp": head.timestamp,
            "currentBlockHash": format!("{h:#x}"),
            "hardFork": "xdpos",
            "transactionOrder": "fees",
            "environment": {
                "baseFee": head.base_fee.unwrap_or(U256::ZERO).to_string(),
                "chainId": c.be.chain.spec().chain_id,
                "gasLimit": head.gas_limit.to_string(),
                "gasPrice": c.be.pool.gas_price().to_string(),
            },
            "forkConfig": {"forkUrl": null, "forkBlockNumber": null, "forkRetryBackoff": null},
        }))
    });
    many(
        reg,
        &["anvil_setMinGasPrice", "hardhat_setMinGasPrice"],
        Cost::C0,
        |c, p| {
            let tip = quantity(p.opt(0))?;
            c.be.pool
                .set_min_tip(tip, false)
                .map_err(RpcError::server)?;
            Ok(Value::Null)
        },
    );
    many(
        reg,
        &["anvil_setBlockGasLimit", "evm_setBlockGasLimit"],
        Cost::C0,
        |c, p| {
            let g = quantity(p.opt(0))?;
            c.be.net.set_gas_ceil(g)?;
            c.be.net.set_gas_floor(g)?;
            Ok(json!(true))
        },
    );
    for (names, why) in [
        (
            &["anvil_setCoinbase", "hardhat_setCoinbase"][..],
            "the coinbase is the validator key's address",
        ),
        (
            &["anvil_setChainId"][..],
            "the chain id is part of the genesis fixture",
        ),
        (
            &["anvil_setIntervalMining", "evm_setIntervalMining"][..],
            "the block period is --dev.period",
        ),
        (
            &[
                "anvil_setNextBlockBaseFeePerGas",
                "hardhat_setNextBlockBaseFeePerGas",
            ][..],
            "the base fee follows the chain rules",
        ),
    ] {
        for n in names {
            reg.add(n, Cost::C0, refuse(why));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alias_serves_both_names() {
        let mut reg = Registry::default();
        reg.add("evm_a", Cost::C0, |_, _| Ok(json!(7)));
        alias(&mut reg, "evm_a", &["anvil_a", "hardhat_a"]);
        for n in ["evm_a", "anvil_a", "hardhat_a"] {
            assert!(reg.get(n).is_some(), "{n}");
        }
        alias(&mut reg, "missing", &["anvil_b"]);
        assert!(reg.get("anvil_b").is_none());
    }

    #[test]
    fn set_time_only_goes_forward() {
        let d = DevControl::default();
        assert!(d.set_time(5, 10).is_err());
        assert_eq!(d.set_time(110, 10).ok(), Some(100));
        assert!(d.set_time(50, 10).is_err());
        assert_eq!(d.clock(10), 110);
    }
}
