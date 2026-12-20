//! `eth_` methods other clients serve that the core `eth` module does not: Reth
//! `eth_getAccount`, the signing methods of geth `TransactionAPI` (this node holds no RPC accounts,
//! so they answer geth's `unknown account` after geth's own argument checks), and the
//! proof-of-work submission stubs of Erigon and Reth.

use crate::{
    eth::{state_at, StateAt},
    json::{h256, q},
    server::{Cost, Ctx, Registry},
    types::{Params, RpcError, R},
};
use serde_json::{json, Value};

pub fn register(r: &mut Registry) {
    r.add("eth_getAccount", Cost::C2, get_account);
    r.add("eth_sign", Cost::C0, sign);
    r.add("eth_signTypedData", Cost::C0, sign);
    r.add("eth_signTransaction", Cost::C0, sign_transaction);
    r.add("eth_resend", Cost::C0, resend);
    // Erigon `SubmitWork`/`SubmitHashrate` without an ethash backend: false
    r.add("eth_submitWork", Cost::C0, |_, _| Ok(json!(false)));
    r.add("eth_submitHashrate", Cost::C0, |_, _| Ok(json!(false)));
}

/// geth `accounts.ErrUnknownAccount`.
fn unknown_account() -> RpcError {
    RpcError::server("unknown account")
}

/// Reth `eth_getAccount(address, block)`: `{balance, nonce, codeHash, storageRoot}` of the account
/// at the block, or null when it does not exist. The storage root is the trie's, as `eth_getProof`.
fn get_account(c: &Ctx, p: &Params) -> R {
    let a = p.address(0)?;
    let StateAt::Block(_, h) = state_at(c, p, 1)? else {
        return Err(RpcError::invalid_params(
            "eth_getAccount is not served on pending",
        ));
    };
    let proof = c.be.state.get_proof(h, a, &[], c.cancel)?;
    Ok(match proof.account {
        None => Value::Null,
        Some(acct) => json!({
            "balance": crate::json::wide_q(&acct.balance),
            "nonce": q(acct.nonce),
            "codeHash": h256(acct.code_hash),
            "storageRoot": h256(proof.storage_root),
        }),
    })
}

/// geth `Sign`: the account manager finds no wallet for any address.
fn sign(_: &Ctx, p: &Params) -> R {
    p.address(0)?;
    Err(unknown_account())
}

/// geth `SignTransaction`: the field checks in geth's order, `setDefaults` (as
/// `eth_fillTransaction`), then no wallet signs.
fn sign_transaction(c: &Ctx, p: &Params) -> R {
    let o = p.obj(0)?;
    let has = |k: &str| o.get(k).is_some_and(|v| !v.is_null());
    if !has("gas") {
        return Err(RpcError::server("gas not specified"));
    }
    let fees = has("maxPriorityFeePerGas") && has("maxFeePerGas");
    if !(has("gasPrice") || fees) {
        return Err(RpcError::server(
            "missing gasPrice or maxFeePerGas/maxPriorityFeePerGas",
        ));
    }
    if !has("nonce") {
        return Err(RpcError::server("nonce not specified"));
    }
    crate::fill::fill_transaction(c, p)?;
    Err(unknown_account())
}

/// geth `Resend`: replaces a pending transaction of one of the node's accounts; it holds none, so
/// no pending transaction matches the defaults-filled one, named by its unsigned hash as geth.
fn resend(c: &Ctx, p: &Params) -> R {
    let o = p.obj(0)?;
    if o.get("nonce").is_none_or(Value::is_null) {
        return Err(RpcError::server(
            "missing transaction nonce in transaction spec",
        ));
    }
    let filled = crate::fill::fill_transaction(c, p)?;
    let hash = filled["tx"]["hash"].as_str().unwrap_or("0x");
    Err(RpcError::server(format!("transaction {hash} not found")))
}
