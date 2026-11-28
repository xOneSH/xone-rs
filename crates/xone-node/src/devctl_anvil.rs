//! The dev methods alloy `AnvilApi` and the viem test client still missed (#2600). Only the
//! `--dev` registry has them.
//!
//! - `anvil_reorg(depth, [[tx, blockOffset], ...])`: [`DevControl::rewind_to`] the head `depth`
//!   blocks back, then mine `depth` new blocks; each listed transaction (raw hex, or a request
//!   object sent unsigned from its `from`) goes into the block at its offset.
//! - `eth_sendUnsignedTransaction(tx)`: `eth_sendTransaction` from any `from`, impersonated for
//!   that one call.
//! - `anvil_dealERC20` / `anvil_setERC20Balance(owner, token, amount)` and
//!   `anvil_setERC20Allowance(owner, spender, token, amount)`: the node finds the mapping slot
//!   by probing `balanceOf` / `allowance` with a state override on each candidate slot (Solidity
//!   and Vyper layouts, base slots 0-127). The first slot whose probe value comes back is written
//!   as a fixture (next block, like `anvil_setStorageAt`). No slot agrees: an error, nothing written.
//! - `anvil_setMiningPaused(bool)` / `anvil_getMiningPaused`: automine off / on.
//! - Aliases: `hardhat_dumpState`, `hardhat_loadState`, `hardhat_autoImpersonateAccount`,
//!   `anvil_setNextBlockPrevRandao` (refused like `hardhat_setPrevRandao`).

use crate::devctl::{mine, quantity, send_transaction, DevControl};
use crate::devctl_compat::alias;
use alloy_primitives::{keccak256, Address, B256, U256};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use xone_rpc::{
    server::{Cost, Ctx, Registry},
    types::{Params, RpcError, R},
};

/// Base slots tried for a token's mapping.
const SLOTS: u64 = 128;

fn word(a: Address) -> [u8; 32] {
    B256::left_padding_from(a.as_slice()).0
}

fn hash2(a: [u8; 32], b: [u8; 32]) -> B256 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&a);
    buf[32..].copy_from_slice(&b);
    keccak256(buf)
}

/// Candidate storage slots of `map[key]` (Solidity `keccak(key . slot)`, Vyper `keccak(slot . key)`).
pub fn balance_slots(owner: Address) -> Vec<B256> {
    (0..SLOTS)
        .flat_map(|s| {
            let s = B256::from(U256::from(s)).0;
            [hash2(word(owner), s), hash2(s, word(owner))]
        })
        .collect()
}

/// Candidate storage slots of `map[owner][spender]`.
pub fn allowance_slots(owner: Address, spender: Address) -> Vec<B256> {
    (0..SLOTS)
        .flat_map(|s| {
            let s = B256::from(U256::from(s)).0;
            [
                hash2(word(spender), hash2(word(owner), s).0),
                hash2(hash2(s, word(owner)).0, word(spender)),
            ]
        })
        .collect()
}

fn u256_arg(p: &Params, i: usize) -> Result<U256, RpcError> {
    match p.opt(i) {
        Some(Value::String(s)) => {
            let t = s.strip_prefix("0x").unwrap_or(s);
            let r = if s.starts_with("0x") {
                U256::from_str_radix(t, 16)
            } else {
                U256::from_str_radix(t, 10)
            };
            r.map_err(|_| RpcError::invalid_params(format!("argument {i}: not a number")))
        }
        Some(Value::Number(n)) => n
            .as_u64()
            .map(U256::from)
            .ok_or_else(|| RpcError::invalid_params(format!("argument {i}: not a number"))),
        _ => Err(RpcError::invalid_params(format!(
            "argument {i}: expected an amount"
        ))),
    }
}

/// The first of `slots` that makes `token.call(data)` return the probe value under an override.
fn find_slot(c: &Ctx, token: Address, data: Vec<u8>, slots: &[B256]) -> Result<B256, RpcError> {
    let probe = B256::from(U256::from_be_bytes(keccak256(b"xone-dealERC20-probe").0) >> 8);
    let (_, head) = c.be.chain.head();
    let rules = c.be.chain.spec().ethereum_rules;
    let mut req = xone_rpc::call_args::parse(
        &json!({"to": format!("{token:#x}"), "data": format!("0x{}", alloy_primitives::hex::encode(&data))})
            .as_object()
            .cloned()
            .unwrap_or_default(),
        c.limits.call_gas_cap,
        c.be.chain.spec().chain_id,
        rules,
    )?;
    for slot in slots {
        if c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(RpcError::internal("cancelled"));
        }
        let o = json!({ format!("{token:#x}"): {"stateDiff": { format!("{slot:#x}"): format!("{probe:#x}") }} });
        req.overrides.accounts = xone_rpc::overrides::state(Some(&o), 0, rules)?;
        let out = c.be.state.call(head, &req, c.cancel)?;
        if out.error.is_none() && out.output.as_ref() == probe.as_slice() {
            return Ok(*slot);
        }
    }
    Err(RpcError::server(format!(
        "no storage slot of {token:#x} answers the probe; nothing was written"
    )))
}

fn set_slot(d: &DevControl, token: Address, slot: B256, v: U256) -> R {
    d.fixtures
        .set_storage(token, slot, v)
        .map_err(RpcError::invalid_params)?;
    Ok(Value::Null)
}

/// `eth_sendUnsignedTransaction`: impersonates `from` for this one transaction.
fn send_unsigned(d: &DevControl, c: &Ctx, p: &Params) -> R {
    let from = p
        .obj(0)?
        .get("from")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Address>().ok())
        .ok_or_else(|| RpcError::invalid_params("from is required"))?;
    let started = !d.impersonate.is_impersonating(from);
    if started {
        d.impersonate
            .start(from)
            .map_err(RpcError::invalid_params)?;
    }
    let r = send_transaction(d, c, p);
    if started {
        d.impersonate.stop(from);
    }
    r
}

/// `anvil_reorg` transactions grouped by block offset; an offset at or past `depth` is refused.
fn reorg_plan(depth: u64, txs: Option<&Value>) -> Result<BTreeMap<u64, Vec<Value>>, RpcError> {
    let mut plan: BTreeMap<u64, Vec<Value>> = BTreeMap::new();
    let list = match txs {
        None | Some(Value::Null) => return Ok(plan),
        Some(Value::Array(v)) => v,
        _ => {
            return Err(RpcError::invalid_params(
                "argument 1: expected [[tx, blockOffset], ...]",
            ))
        }
    };
    for e in list {
        let pair = e
            .as_array()
            .filter(|a| a.len() == 2)
            .ok_or_else(|| RpcError::invalid_params("each entry is [tx, blockOffset]"))?;
        let at = quantity(pair.get(1))?;
        if at >= depth {
            return Err(RpcError::invalid_params(format!(
                "block offset {at} is not below the depth {depth}"
            )));
        }
        plan.entry(at).or_default().push(pair[0].clone());
    }
    Ok(plan)
}

fn reorg(d: &DevControl, c: &Ctx, p: &Params) -> R {
    let depth = quantity(p.opt(0))?;
    if depth == 0 {
        return Err(RpcError::invalid_params("depth must be at least 1"));
    }
    let plan = reorg_plan(depth, p.opt(1))?;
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
    for i in 0..depth {
        for tx in plan.get(&i).into_iter().flatten() {
            match tx {
                Value::String(s) => {
                    let raw = alloy_primitives::hex::decode(s)
                        .map_err(|_| RpcError::invalid_params("a raw transaction is not hex"))?;
                    c.be.pool.add_raw(&raw).map_err(RpcError::server)?;
                }
                Value::Object(_) => {
                    let v = [tx.clone()];
                    let one = Params {
                        v: &v,
                        head: p.head,
                        head_hash: p.head_hash,
                        finalized: p.finalized,
                        safe: p.safe,
                        earliest: p.earliest,
                    };
                    send_unsigned(d, c, &one)?;
                }
                _ => {
                    return Err(RpcError::invalid_params(
                        "a transaction is raw hex or an object",
                    ))
                }
            }
        }
        mine(d, c, 1)?;
    }
    Ok(Value::Null)
}

pub fn register(reg: &mut Registry, dev: &Arc<DevControl>) {
    alias(reg, "anvil_dumpState", &["hardhat_dumpState"]);
    alias(reg, "anvil_loadState", &["hardhat_loadState"]);
    alias(
        reg,
        "anvil_autoImpersonateAccount",
        &["hardhat_autoImpersonateAccount"],
    );
    alias(
        reg,
        "hardhat_setPrevRandao",
        &["anvil_setNextBlockPrevRandao"],
    );
    let d = dev.clone();
    reg.add("eth_sendUnsignedTransaction", Cost::C1, move |c, p| {
        send_unsigned(&d, c, p)
    });
    let d = dev.clone();
    reg.add("anvil_reorg", Cost::C3, move |c, p| reorg(&d, c, p));
    let d = dev.clone();
    reg.add("anvil_setMiningPaused", Cost::C0, move |_, p| {
        let paused = p
            .opt(0)
            .and_then(Value::as_bool)
            .ok_or_else(|| RpcError::invalid_params("expected a boolean"))?;
        d.set_automine(!paused);
        Ok(Value::Null)
    });
    let d = dev.clone();
    reg.add("anvil_getMiningPaused", Cost::C0, move |_, _| {
        Ok(json!(!d.automine()))
    });
    for name in ["anvil_dealERC20", "anvil_setERC20Balance"] {
        let d = dev.clone();
        reg.add(name, Cost::C3, move |c, p| {
            let (owner, token, amount) = (p.address(0)?, p.address(1)?, u256_arg(p, 2)?);
            let mut data = vec![0x70, 0xa0, 0x82, 0x31];
            data.extend_from_slice(&word(owner));
            let slot = find_slot(c, token, data, &balance_slots(owner))?;
            set_slot(&d, token, slot, amount)
        });
    }
    let d = dev.clone();
    reg.add("anvil_setERC20Allowance", Cost::C3, move |c, p| {
        let (owner, spender, token, amount) =
            (p.address(0)?, p.address(1)?, p.address(2)?, u256_arg(p, 3)?);
        let mut data = vec![0xdd, 0x62, 0xed, 0x3e];
        data.extend_from_slice(&word(owner));
        data.extend_from_slice(&word(spender));
        let slot = find_slot(c, token, data, &allowance_slots(owner, spender))?;
        set_slot(&d, token, slot, amount)
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solidity_slot_layouts() {
        let owner = Address::repeat_byte(0x11);
        let spender = Address::repeat_byte(0x22);
        // balances at slot 0: keccak(pad(owner) . pad(0))
        let mut b = [0u8; 64];
        b[12..32].copy_from_slice(owner.as_slice());
        assert_eq!(balance_slots(owner)[0], keccak256(b));
        assert_eq!(balance_slots(owner).len(), 256);
        // allowances at slot 1: keccak(pad(spender) . keccak(pad(owner) . pad(1)))
        b[63] = 1;
        let inner = keccak256(b);
        let mut o = [0u8; 64];
        o[12..32].copy_from_slice(spender.as_slice());
        o[32..].copy_from_slice(inner.as_slice());
        assert_eq!(allowance_slots(owner, spender)[2], keccak256(o));
    }

    #[test]
    fn reorg_plan_groups_by_offset() {
        let v = json!([["0x01", 0], ["0x02", "0x1"], ["0x03", 0]]);
        let p = reorg_plan(2, Some(&v)).unwrap();
        assert_eq!(p[&0].len(), 2);
        assert_eq!(p[&1].len(), 1);
        assert!(
            reorg_plan(1, Some(&v)).is_err(),
            "offset 1 is not below depth 1"
        );
        assert!(reorg_plan(3, None).unwrap().is_empty());
    }
}
