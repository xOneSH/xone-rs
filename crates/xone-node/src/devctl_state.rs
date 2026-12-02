//! More Anvil and Hardhat names for the `--dev` controls. Only the dev registry has them.
//!
//! - `anvil_dumpState` / `anvil_loadState`: Anvil's `SerializableState` (`accounts` with nonce,
//!   balance, code and storage), gzip and hex-encoded. The load becomes fixtures, so it is in the
//!   state of the next block, as every other fixture setter.
//! - `anvil_mine_detailed`: `anvil_mine`, answering the new blocks with their transactions.
//! - `anvil_autoImpersonateAccount`: every sender of `eth_sendTransaction` is impersonated.
//! - `anvil_setBlockTimestampInterval` / `anvil_removeBlockTimestampInterval`.
//! - Accepted without effect, as in Anvil or because the node log has its own controls
//!   (`--verbosity`, `admin_changeLogLevel`): `anvil_enableTraces`, `anvil_setLoggingEnabled`,
//!   `hardhat_setLoggingEnabled`.
//! - Refused with a reason: `anvil_setRpcUrl` (the fork source is fixed by `--dev.fork`) and
//!   `hardhat_setPrevRandao` (XDPoS headers carry no randomness).

use crate::devctl::{count, mine, DevControl};
use alloy_primitives::{hex, Address, Bytes, B256, U256};
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::sync::Arc;
use xone_rpc::{
    server::{Cost, Ctx, Registry},
    types::{Params, RpcError},
};

/// The most accounts one dump or load carries.
pub const MAX_ACCOUNTS: usize = 10_000;

fn ex(e: impl std::fmt::Display) -> RpcError {
    RpcError::internal(e.to_string())
}

/// The state of the head block as Anvil's `SerializableState` JSON.
pub fn dump(c: &Ctx) -> Result<Value, RpcError> {
    let (n, head) = c.be.chain.head();
    let mut accounts = Map::new();
    let mut start = B256::ZERO;
    loop {
        let page =
            c.be.chain
                .account_page(head, start, 256, false, false, false, c.cancel)?;
        for a in page.accounts {
            let Some(addr) = a.address else { continue };
            if accounts.len() == MAX_ACCOUNTS {
                return Err(RpcError::server(format!(
                    "the state has more than {MAX_ACCOUNTS} accounts"
                )));
            }
            let storage: Map<String, Value> = a
                .storage
                .iter()
                .filter_map(|(_, k, v): &(B256, Option<B256>, U256)| {
                    k.map(|k| (format!("{k:#x}"), json!(format!("{v:#x}"))))
                })
                .collect();
            accounts.insert(
                format!("{addr:#x}"),
                json!({
                    "nonce": a.account.nonce,
                    "balance": format!("0x{}", hex::encode(a.account.balance.to_be_bytes())),
                    "code": format!("0x{}", hex::encode(a.code.unwrap_or_default())),
                    "storage": storage,
                }),
            );
        }
        match page.next {
            Some(s) => start = s,
            None => break,
        }
    }
    Ok(json!({
        "block": {"number": format!("{n:#x}")},
        "accounts": accounts,
        "best_block_number": format!("{n:#x}"),
        "blocks": [],
        "transactions": [],
    }))
}

pub fn gzip_hex(v: &Value) -> Result<String, RpcError> {
    let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(v.to_string().as_bytes()).map_err(ex)?;
    Ok(format!("0x{}", hex::encode(z.finish().map_err(ex)?)))
}

/// The JSON of a dump: gzip or plain bytes, as Anvil reads it.
pub fn unpack(raw: &[u8]) -> Result<Value, RpcError> {
    let mut plain = Vec::new();
    let body = if raw.starts_with(&[0x1f, 0x8b]) {
        flate2::read::GzDecoder::new(raw)
            .take(64 << 20)
            .read_to_end(&mut plain)
            .map_err(|e| RpcError::invalid_params(format!("bad gzip: {e}")))?;
        &plain[..]
    } else {
        raw
    };
    serde_json::from_slice(body).map_err(|e| RpcError::invalid_params(format!("bad state: {e}")))
}

fn word(s: &str) -> Result<B256, String> {
    let u: U256 = s.parse().map_err(|e| format!("{s}: {e}"))?;
    Ok(B256::from(u))
}

/// Queues a dump's accounts as fixtures; returns how many.
pub fn load(d: &DevControl, state: &Value) -> Result<usize, String> {
    let accounts = state
        .get("accounts")
        .and_then(Value::as_object)
        .ok_or("the state has no accounts object")?;
    if accounts.len() > MAX_ACCOUNTS {
        return Err(format!("more than {MAX_ACCOUNTS} accounts"));
    }
    let fx = &d.fixtures;
    for (a, v) in accounts {
        let addr: Address = a.parse().map_err(|e| format!("{a}: {e}"))?;
        if let Some(b) = v.get("balance").and_then(Value::as_str) {
            fx.set_balance(addr, crate::fixtures::parse_wide(b)?)?;
        }
        if let Some(n) = v.get("nonce") {
            let n = n
                .as_u64()
                .or_else(|| {
                    n.as_str()
                        .and_then(|s| word(s).ok())
                        .map(|w| U256::from_be_bytes(w.0).saturating_to::<u64>())
                })
                .ok_or_else(|| format!("{a}: bad nonce"))?;
            fx.set_nonce(addr, n)?;
        }
        if let Some(code) = v.get("code").and_then(Value::as_str) {
            let code: Bytes = code.parse().map_err(|e| format!("{a}: code: {e}"))?;
            if !code.is_empty() {
                fx.set_code(addr, code)?;
            }
        }
        if let Some(st) = v.get("storage").and_then(Value::as_object) {
            for (k, val) in st {
                let val = val.as_str().ok_or_else(|| format!("{a}: storage {k}"))?;
                fx.set_storage(addr, word(k)?, U256::from_be_bytes(word(val)?.0))?;
            }
        }
    }
    Ok(accounts.len())
}

fn flag(p: &Params) -> Result<bool, RpcError> {
    p.opt(0)
        .and_then(Value::as_bool)
        .ok_or_else(|| RpcError::invalid_params("expected a boolean"))
}

fn noop(reg: &mut Registry, name: &'static str) {
    reg.add(name, Cost::C0, |_, _| Ok(Value::Null));
}

pub fn register(reg: &mut Registry, dev: &Arc<DevControl>) {
    reg.add("anvil_dumpState", Cost::C3, |c, _| {
        gzip_hex(&dump(c)?).map(Value::String)
    });
    let d = dev.clone();
    reg.add("anvil_loadState", Cost::C3, move |_, p| {
        let raw = p
            .opt(0)
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("expected hex bytes"))?;
        let raw = hex::decode(raw).map_err(|e| RpcError::invalid_params(e.to_string()))?;
        load(&d, &unpack(&raw)?).map_err(RpcError::invalid_params)?;
        Ok(json!(true))
    });
    let d = dev.clone();
    reg.add("anvil_mine_detailed", Cost::C3, move |c, p| {
        let n = match p.opt(0) {
            None | Some(Value::Null) => 1,
            v => count(v)?,
        };
        let (before, _) = c.be.chain.head();
        mine(&d, c, n)?;
        let (after, _) = c.be.chain.head();
        let mut out = Vec::new();
        for k in before.saturating_add(1)..=after {
            let v =
                c.be.chain
                    .hash_by_number(k)
                    .and_then(|h| c.be.chain.block(h))
                    .ok_or_else(|| RpcError::internal(format!("no block {k}")))?;
            out.push(xone_rpc::json::block_json(&v, true, c.be.chain.spec())?);
        }
        Ok(Value::Array(out))
    });
    let d = dev.clone();
    reg.add("anvil_autoImpersonateAccount", Cost::C0, move |_, p| {
        d.impersonate.set_auto(flag(p)?);
        Ok(Value::Null)
    });
    let d = dev.clone();
    reg.add("anvil_setBlockTimestampInterval", Cost::C0, move |c, p| {
        let secs = crate::devctl::quantity(p.opt(0))?;
        let (_, h) = c.be.chain.head();
        let t = c.be.chain.header(h).map_or(0, |x| x.timestamp);
        d.set_interval(secs, t).map_err(RpcError::invalid_params)?;
        Ok(Value::Null)
    });
    let d = dev.clone();
    reg.add(
        "anvil_removeBlockTimestampInterval",
        Cost::C0,
        move |_, _| Ok(json!(d.remove_interval())),
    );
    noop(reg, "anvil_enableTraces");
    for n in ["anvil_setLoggingEnabled", "hardhat_setLoggingEnabled"] {
        reg.add(n, Cost::C0, |_, p| flag(p).map(|_| Value::Null));
    }
    reg.add("anvil_setRpcUrl", Cost::C0, |_, _| {
        Err(RpcError::server(
            "not supported on an XDPoS dev chain: the fork source is fixed by --dev.fork",
        ))
    });
    reg.add("hardhat_setPrevRandao", Cost::C0, |_, _| {
        Err(RpcError::server(
            "not supported on an XDPoS dev chain: headers carry no randomness",
        ))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dump_packs_and_loads_back_as_fixtures() {
        let a = "0x00000000000000000000000000000000000000aa";
        let state = json!({"accounts": {a: {
            "nonce": 3, "balance": "0x10", "code": "0x6000",
            "storage": {"0x1": "0x2"},
        }}});
        let packed = gzip_hex(&state).expect("gzip");
        let raw = hex::decode(packed).expect("hex");
        assert_eq!(unpack(&raw).expect("unpack"), state);
        assert_eq!(unpack(state.to_string().as_bytes()).expect("plain"), state);
        let d = DevControl::default();
        assert_eq!(load(&d, &state), Ok(1));
        let fx = d.fixtures.drain();
        let want: Address = a.parse().expect("addr");
        let (_, f) = fx.iter().find(|(x, _)| *x == want).expect("fixture");
        assert_eq!(f.nonce, Some(3));
        assert_eq!(f.code.as_ref().map(|c| c.len()), Some(2));
        assert_eq!(f.storage.len(), 1);
        assert!(load(&d, &json!({})).is_err());
    }

    #[test]
    fn interval_sets_each_next_block_time() {
        let d = DevControl::default();
        d.set_min_gap(2);
        assert!(d.set_interval(1, 100).is_err());
        d.set_interval(10, 100).expect("interval");
        assert_eq!(d.next_timestamp(), Some(110));
        d.produced_at(110, 50);
        assert_eq!(d.next_timestamp(), Some(120));
        assert!(d.remove_interval());
        assert_eq!(d.next_timestamp(), None);
        assert!(!d.remove_interval());
    }

    #[test]
    fn auto_impersonation_covers_every_sender_until_reset() {
        let d = DevControl::default();
        let x = Address::repeat_byte(5);
        assert!(!d.impersonate.is_impersonating(x));
        d.impersonate.set_auto(true);
        assert!(d.impersonate.is_impersonating(x));
        d.impersonate.stop_all();
        assert!(!d.impersonate.is_impersonating(x));
    }
}
