//! geth `internal/ethapi/override`: the `stateOverride` and `blockOverrides` arguments of
//! `eth_call`, `eth_estimateGas`, `debug_traceCall` and `trace_call`, decoded with the `hexutil` rules.
//!
//! A malformed field is refused with the `encoding/json` text, as geth does; unknown fields are
//! ignored (Go's decoder). `movePrecompileToAddress` is accepted on Ethereum rules only: the
//! precompile set of an XDC chain is fixed per fork.

use crate::types::RpcError;
use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use xone_executor::call::{AccountOverride, BlockOverrides};

struct At<'a> {
    arg: usize,
    ty: &'a str,
}

impl At<'_> {
    fn err(&self, field: &str, what: &str, ty: &str) -> RpcError {
        RpcError::invalid_params(format!(
            "invalid argument {}: json: cannot unmarshal {what} into Go struct field {}.{field} of type {ty}",
            self.arg, self.ty
        ))
    }

    fn text<'v>(&self, v: &'v Value, field: &str, ty: &str) -> Result<&'v str, RpcError> {
        v.as_str().ok_or_else(|| self.err(field, "non-string", ty))
    }

    /// hexutil `Big` / `Uint64` digits, at most `bits` bits.
    fn number(&self, v: &Value, field: &str, ty: &str, bits: usize) -> Result<U256, RpcError> {
        let s = self.text(v, field, ty)?;
        let e = |what: &str| self.err(field, what, ty);
        let raw = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .ok_or_else(|| e("hex string without 0x prefix"))?;
        if raw.is_empty() {
            return Err(e("hex string \"0x\""));
        }
        if raw.len() > 1 && raw.starts_with('0') {
            return Err(e("hex number with leading zero digits"));
        }
        if !crate::types::all_hex(raw) {
            return Err(e("invalid hex string"));
        }
        if raw.len() > bits / 4 {
            return Err(e(&format!("hex number > {bits} bits")));
        }
        U256::from_str_radix(raw, 16).map_err(|_| e("invalid hex string"))
    }

    fn big(&self, v: &Value, field: &str) -> Result<U256, RpcError> {
        self.number(v, field, "*hexutil.Big", 256)
    }

    fn u64(&self, v: &Value, field: &str) -> Result<u64, RpcError> {
        Ok(self.number(v, field, "*hexutil.Uint64", 64)?.to::<u64>())
    }

    fn bytes(&self, v: &Value, field: &str) -> Result<Bytes, RpcError> {
        let ty = "*hexutil.Bytes";
        let s = self.text(v, field, ty)?;
        let raw = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .ok_or_else(|| self.err(field, "hex string without 0x prefix", ty))?;
        if raw.len() % 2 != 0 {
            return Err(self.err(field, "hex string of odd length", ty));
        }
        if !crate::types::all_hex(raw) {
            return Err(self.err(field, "invalid hex string", ty));
        }
        alloy_primitives::hex::decode(raw)
            .map(Bytes::from)
            .map_err(|_| self.err(field, "invalid hex string", ty))
    }

    fn fixed<const N: usize>(&self, s: &str, field: &str, ty: &str) -> Result<[u8; N], RpcError> {
        let raw = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .ok_or_else(|| self.err(field, "hex string without 0x prefix", ty))?;
        if raw.len() != 2 * N {
            return Err(RpcError::invalid_params(format!(
                "invalid argument {}: hex string has length {}, want {} for {ty}",
                self.arg,
                raw.len(),
                2 * N
            )));
        }
        let mut out = [0u8; N];
        alloy_primitives::hex::decode_to_slice(raw, &mut out)
            .map_err(|_| self.err(field, "invalid hex string", ty))?;
        Ok(out)
    }

    fn slots(&self, v: &Value, field: &str) -> Result<BTreeMap<B256, B256>, RpcError> {
        let ty = "map[common.Hash]common.Hash";
        let Value::Object(m) = v else {
            return Err(self.err(field, "non-object", ty));
        };
        m.iter()
            .map(|(k, v)| {
                let k = B256::from(self.fixed::<32>(k, field, "common.Hash")?);
                let v = B256::from(self.fixed::<32>(
                    self.text(v, field, "common.Hash")?,
                    field,
                    "common.Hash",
                )?);
                Ok((k, v))
            })
            .collect()
    }
}

/// `null` and absent are "not set".
fn set<'a>(o: &'a Map<String, Value>, k: &str) -> Option<&'a Value> {
    o.get(k).filter(|v| !v.is_null())
}

fn object(v: Option<&Value>, arg: usize, ty: &str) -> Result<Option<Map<String, Value>>, RpcError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(o)) => Ok(Some(o.clone())),
        Some(_) => Err(RpcError::invalid_params(format!(
            "invalid argument {arg}: json: cannot unmarshal non-object into Go value of type {ty}"
        ))),
    }
}

/// geth `override.StateOverride` (`map[common.Address]OverrideAccount`) at argument `arg`.
pub fn state(
    v: Option<&Value>,
    arg: usize,
    allow_move: bool,
) -> Result<BTreeMap<Address, AccountOverride>, RpcError> {
    state_inner(v, arg, allow_move)
}

fn is_precompile(a: Address) -> bool {
    let n = U256::from_be_slice(a.as_slice());
    (n >= U256::from(1) && n <= U256::from(0x11)) || n == U256::from(0x100)
}

fn state_inner(
    v: Option<&Value>,
    arg: usize,
    allow_move: bool,
) -> Result<BTreeMap<Address, AccountOverride>, RpcError> {
    let Some(m) = object(v, arg, "override.StateOverride")? else {
        return Ok(BTreeMap::new());
    };
    let at = At {
        arg,
        ty: "OverrideAccount",
    };
    let mut out = BTreeMap::new();
    for (k, v) in &m {
        let a = Address::from(at.fixed::<20>(k, "address", "common.Address")?);
        let Value::Object(o) = v else {
            return Err(RpcError::invalid_params(format!(
                "invalid argument {arg}: json: cannot unmarshal non-object into Go value of type override.OverrideAccount"
            )));
        };
        let move_to = if let Some(v) = set(o, "movePrecompileToAddress") {
            if !allow_move {
                return Err(RpcError::invalid_params(format!(
                    "invalid argument {arg}: movePrecompileToAddress is not supported by this node"
                )));
            }
            let s = v.as_str().ok_or_else(|| {
                RpcError::new(-32000, "movePrecompileToAddress must be an address")
            })?;
            Some(Address::from(at.fixed::<20>(
                s,
                "movePrecompileToAddress",
                "common.Address",
            )?))
        } else {
            None
        };
        out.insert(
            a,
            AccountOverride {
                balance: set(o, "balance")
                    .map(|v| at.big(v, "balance"))
                    .transpose()?,
                nonce: set(o, "nonce").map(|v| at.u64(v, "nonce")).transpose()?,
                code: set(o, "code").map(|v| at.bytes(v, "code")).transpose()?,
                state: set(o, "state").map(|v| at.slots(v, "state")).transpose()?,
                state_diff: set(o, "stateDiff")
                    .map(|v| at.slots(v, "stateDiff"))
                    .transpose()?,
                move_precompile_to: move_to,
            },
        );
    }
    if allow_move {
        for (from, acc) in &out {
            let Some(to) = acc.move_precompile_to else {
                continue;
            };
            if !is_precompile(*from) {
                return Err(RpcError::new(
                    -32000,
                    format!("account {from} is not a precompile"),
                ));
            }
            if *from == to {
                return Err(RpcError::new(
                    -32000,
                    format!("account {from} is already a precompile of the same address"),
                ));
            }
            if out.contains_key(&to) {
                return Err(RpcError::new(
                    -32000,
                    format!("account {to} is already overridden"),
                ));
            }
            // two precompiles may move to one address; the execution-apis
            // fixture ethSimulate-move-two-accounts-to-same (geth) answers a result, not -38023
        }
    }
    Ok(out)
}

const STATE_OVERRIDE_KEYS: &[&str] = &[
    "balance",
    "nonce",
    "code",
    "state",
    "stateDiff",
    "movePrecompileToAddress",
];
const BLOCK_OVERRIDE_KEYS: &[&str] = &[
    "number",
    "time",
    "difficulty",
    "gasLimit",
    "feeRecipient",
    "coinbase",
    "baseFeePerGas",
    "baseFee",
    "blobBaseFee",
    "prevRandao",
    "random",
    "beaconRoot",
    "parentBeaconBlockRoot",
    "withdrawals",
    "slotNumber",
];

pub fn state_strict_sim(
    v: Option<&Value>,
    arg: usize,
    allow_move: bool,
) -> Result<BTreeMap<Address, AccountOverride>, RpcError> {
    state_strict_inner(v, arg, allow_move)
}

fn state_strict_inner(
    v: Option<&Value>,
    arg: usize,
    allow_move: bool,
) -> Result<BTreeMap<Address, AccountOverride>, RpcError> {
    if let Some(Value::Object(m)) = v {
        for (k, v) in m {
            let a = k; // address checked by state()
            if let Value::Object(o) = v {
                for field in o.keys() {
                    if !STATE_OVERRIDE_KEYS.contains(&field.as_str()) {
                        return Err(RpcError::invalid_params(format!(
                            "invalid argument {arg}: unknown field \"{field}\" in state override for {k}"
                        )));
                    }
                }
            }
            let _ = a;
        }
    }
    state_inner(v, arg, allow_move)
}

/// Like [`block`], but unknown keys are refused with -32602 (geth `eth_simulateV1`).
pub fn block_strict(v: Option<&Value>, arg: usize) -> Result<BlockOverrides, RpcError> {
    if let Some(Value::Object(o)) = v {
        for field in o.keys() {
            if !BLOCK_OVERRIDE_KEYS.contains(&field.as_str()) {
                return Err(RpcError::invalid_params(format!(
                    "invalid argument {arg}: unknown field \"{field}\" in block overrides"
                )));
            }
        }
    }
    block_inner(v, arg)
}

/// geth `override.BlockOverrides` at argument `arg`. The pinned geth-XDC names the coinbase
/// `feeRecipient` and the base fee `baseFeePerGas`; `coinbase` and `baseFee` are unknown fields
/// and ignored, as Go's decoder does (an archive call with `coinbase` returns the real author).
pub fn block(v: Option<&Value>, arg: usize) -> Result<BlockOverrides, RpcError> {
    // geth `BlockOverrides.Apply`: only eth_simulateV1 takes these two; the others refuse them as
    // invalid params (`invalidParamsError`, -32602; Hive rpc-compat
    // `trace-call-block-override-withdrawals-32602`)
    if let Some(Value::Object(o)) = v {
        for k in ["beaconRoot", "withdrawals"] {
            if set(o, k).is_some() {
                return Err(RpcError::invalid_params(format!(
                    "block override \"{k}\" is not supported for this RPC method"
                )));
            }
        }
    }
    block_inner(v, arg)
}

fn block_inner(v: Option<&Value>, arg: usize) -> Result<BlockOverrides, RpcError> {
    let Some(o) = object(v, arg, "override.BlockOverrides")? else {
        return Ok(BlockOverrides::default());
    };
    let at = At {
        arg,
        ty: "BlockOverrides",
    };
    let coinbase = match set(&o, "feeRecipient") {
        Some(v) => Some(Address::from(at.fixed::<20>(
            at.text(v, "feeRecipient", "*common.Address")?,
            "feeRecipient",
            "*common.Address",
        )?)),
        None => None,
    };
    let number = match set(&o, "number") {
        Some(v) => Some(
            u64::try_from(at.big(v, "number")?)
                .map_err(|_| at.err("number", "number above 2^64", "*hexutil.Big"))?,
        ),
        None => None,
    };
    Ok(BlockOverrides {
        number,
        difficulty: set(&o, "difficulty")
            .map(|v| at.big(v, "difficulty"))
            .transpose()?,
        time: set(&o, "time").map(|v| at.u64(v, "time")).transpose()?,
        gas_limit: set(&o, "gasLimit")
            .map(|v| at.u64(v, "gasLimit"))
            .transpose()?,
        coinbase,
        base_fee: set(&o, "baseFeePerGas")
            .map(|v| at.big(v, "baseFeePerGas"))
            .transpose()?,
        blob_base_fee: set(&o, "blobBaseFee")
            .map(|v| at.big(v, "blobBaseFee"))
            .transpose()?,
        prev_randao: match set(&o, "prevRandao").or_else(|| set(&o, "random")) {
            Some(v) => {
                let field = if o.contains_key("prevRandao") {
                    "prevRandao"
                } else {
                    "random"
                };
                Some(B256::from(at.fixed::<32>(
                    at.text(v, field, "*common.Hash")?,
                    field,
                    "*common.Hash",
                )?))
            }
            None => None,
        },
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use serde_json::json;

    #[test]
    fn state_overrides_take_hex_digits_only() {
        for (f, v) in [("code", "0x0x6000"), ("balance", "0x1_0"), ("nonce", "0x_")] {
            let o = json!({"0x00000000000000000000000000000000000000aa": {f: v}});
            assert!(state(Some(&o), 2, false).is_err(), "{f}={v}");
        }
    }

    #[test]
    fn state_overrides_decode_and_refuse_bad_fields() {
        let v = json!({"0x00000000000000000000000000000000000000aa": {
            "balance": "0x10", "nonce": "0x2", "code": "0x6000",
            "stateDiff": {"0x0000000000000000000000000000000000000000000000000000000000000001":
                          "0x0000000000000000000000000000000000000000000000000000000000000002"}
        }});
        let m = state(Some(&v), 2, false).unwrap();
        let a = &m[&Address::with_last_byte(0xaa)];
        assert_eq!(a.balance, Some(U256::from(16u64)));
        assert_eq!(a.nonce, Some(2));
        assert_eq!(a.code, Some(Bytes::from_static(&[0x60, 0x00])));
        assert_eq!(a.state_diff.as_ref().unwrap().len(), 1);
        let bad = json!({"0x00000000000000000000000000000000000000aa": {"balance": "16"}});
        assert_eq!(
            state(Some(&bad), 2, false).unwrap_err().message,
            "invalid argument 2: json: cannot unmarshal hex string without 0x prefix into Go struct field OverrideAccount.balance of type *hexutil.Big"
        );
        assert!(state(None, 2, false).unwrap().is_empty());
    }

    #[test]
    fn call_refuses_beacon_root_and_withdrawals_and_checks_moves() {
        for k in ["beaconRoot", "withdrawals"] {
            let v = json!({ k: "0x00" });
            let e = block(Some(&v), 3).unwrap_err();
            assert_eq!(e.code, -32602);
            assert_eq!(
                e.message,
                format!("block override \"{k}\" is not supported for this RPC method")
            );
        }
        let z = "0x0000000000000000000000000000000000000001";
        let t = "0x0000000000000000000000000000000000000023";
        let v = json!({z: {"movePrecompileToAddress": t}});
        assert!(state(Some(&v), 2, false).is_err());
        let m = state(Some(&v), 2, true).unwrap();
        assert_eq!(
            m[&Address::with_last_byte(1)].move_precompile_to,
            Some(Address::with_last_byte(0x23))
        );
        let v = json!({z: {"movePrecompileToAddress": t}, t: {"balance": "0x1"}});
        assert_eq!(
            state(Some(&v), 2, true).unwrap_err().message,
            format!("account {t} is already overridden")
        );
    }

    #[test]
    fn block_overrides_use_the_pinned_field_names_and_ignore_the_old_ones() {
        let v = json!({"number": "0x64", "time": "0x5", "feeRecipient": "0x00000000000000000000000000000000000000bb", "baseFeePerGas": "0x7", "blobBaseFee": "0x0"});
        let b = block(Some(&v), 3).unwrap();
        assert_eq!(b.number, Some(100));
        assert_eq!(b.time, Some(5));
        assert_eq!(b.coinbase, Some(Address::with_last_byte(0xbb)));
        assert_eq!(b.base_fee, Some(U256::from(7u64)));
        assert_eq!(b.blob_base_fee, Some(U256::ZERO));
        // geth's decoder skips unknown fields: `coinbase` and `baseFee` change nothing
        let v = json!({"coinbase": "0x00000000000000000000000000000000000000bb", "baseFee": "0x7"});
        assert_eq!(block(Some(&v), 3).unwrap(), BlockOverrides::default());
    }
}
