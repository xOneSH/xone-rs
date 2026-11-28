//! `eth_fillTransaction` (geth `internal/ethapi/api.go` `FillTransaction`, with `setDefaults`,
//! `setFeeDefaults` and `ToTransaction` of `transaction_args.go`): complete the fields of an
//! unsigned transaction (fees, value, nonce, gas, chain id) and return it as
//! `{raw, tx}`: the unsigned binary encoding and the transaction object, signature fields zero.
//!
//! Nothing is signed. `eth_resend` and `eth_sendTransaction` need an account manager; this node
//! holds none for RPC (`eth_accounts` is `[]`), so `eth_resend` answers as geth with no wallet (`eth_compat`).
//!
//! A request with `blobs`, `commitments` or `proofs` is refused: this node has no KZG library to
//! derive the sidecar. Blob hashes and set-code authorizations are served under `ethereum_rules`,
//! as `eth_call` accepts them.

use crate::{
    api::AccessTuple,
    json::{addr, h256, hex, q, qu},
    server::Ctx,
    types::{Params, RpcError, R},
};
use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_rlp::{Encodable, RlpEncodable};
use serde_json::{json, Map, Value};
use xone_executor::tx::Auth;

/// geth `maxFeePerBlobGas` slack and `BlobTxMaxBlobs` (`params/protocol_params.go`).
const MAX_BLOBS_PER_TX: usize = 6;

#[derive(RlpEncodable)]
struct Item {
    address: Address,
    storage_keys: Vec<B256>,
}

fn items(l: &[AccessTuple]) -> Vec<Item> {
    l.iter()
        .map(|t| Item {
            address: t.address,
            storage_keys: t.storage_keys.clone(),
        })
        .collect()
}

/// The transaction once every field is set, before its type is chosen.
struct Filled {
    chain_id: u64,
    nonce: u64,
    gas: u64,
    to: Option<Address>,
    value: U256,
    data: Bytes,
    gas_price: Option<U256>,
    tip: U256,
    fee_cap: U256,
    access_list: Option<Vec<AccessTuple>>,
    blob_fee_cap: U256,
    blob_hashes: Option<Vec<B256>>,
    auths: Option<Vec<Auth>>,
}

/// geth `ToTransaction(DynamicFeeTxType)`: set-code, blob or dynamic-fee, and legacy when a gas
/// price is given (the access list is then dropped, as geth does).
fn encode(t: &Filled) -> Result<(u8, Vec<u8>), RpcError> {
    let zero = U256::ZERO;
    let kind = TxKind::from(t.to);
    let al = || items(t.access_list.as_deref().unwrap_or(&[]));
    let need_to = |what: &str| {
        t.to.ok_or_else(|| RpcError::server(format!("missing \"to\" in {what} transaction")))
    };
    let mut body = Vec::new();
    let ty = if let Some(p) = t.gas_price {
        let mut f = Vec::new();
        t.nonce.encode(&mut f);
        p.encode(&mut f);
        t.gas.encode(&mut f);
        kind.encode(&mut f);
        t.value.encode(&mut f);
        t.data.encode(&mut f);
        for _ in 0..3 {
            zero.encode(&mut f);
        }
        list(&f, &mut body);
        0
    } else if let Some(auths) = &t.auths {
        let to = need_to("set-code")?;
        let mut f = Vec::new();
        common(t, &mut f);
        to.encode(&mut f);
        t.value.encode(&mut f);
        t.data.encode(&mut f);
        al().encode(&mut f);
        auths.encode(&mut f);
        for _ in 0..3 {
            zero.encode(&mut f);
        }
        list(&f, &mut body);
        4
    } else if let Some(h) = &t.blob_hashes {
        let to = need_to("blob")?;
        let mut f = Vec::new();
        common(t, &mut f);
        to.encode(&mut f);
        t.value.encode(&mut f);
        t.data.encode(&mut f);
        al().encode(&mut f);
        t.blob_fee_cap.encode(&mut f);
        h.encode(&mut f);
        for _ in 0..3 {
            zero.encode(&mut f);
        }
        list(&f, &mut body);
        3
    } else {
        let mut f = Vec::new();
        common(t, &mut f);
        kind.encode(&mut f);
        t.value.encode(&mut f);
        t.data.encode(&mut f);
        al().encode(&mut f);
        for _ in 0..3 {
            zero.encode(&mut f);
        }
        list(&f, &mut body);
        2
    };
    Ok((ty, body))
}

/// chain id, nonce, tip, fee cap and gas: the head of a type 2, 3 or 4 payload.
fn common(t: &Filled, f: &mut Vec<u8>) {
    t.chain_id.encode(f);
    t.nonce.encode(f);
    t.tip.encode(f);
    t.fee_cap.encode(f);
    t.gas.encode(f);
}

fn list(payload: &[u8], out: &mut Vec<u8>) {
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(out);
    out.extend_from_slice(payload);
}

/// geth `Transaction.MarshalJSON` of an unsigned transaction.
fn tx_json(ty: u8, t: &Filled, hash: B256) -> Value {
    let mut m = Map::new();
    m.insert("type".into(), q(u64::from(ty)));
    if ty != 0 {
        m.insert("chainId".into(), q(t.chain_id));
    }
    m.insert("nonce".into(), q(t.nonce));
    m.insert("to".into(), t.to.map_or(Value::Null, addr));
    m.insert("gas".into(), q(t.gas));
    let legacy = ty == 0;
    m.insert(
        "gasPrice".into(),
        t.gas_price.filter(|_| legacy).map_or(Value::Null, qu),
    );
    m.insert(
        "maxPriorityFeePerGas".into(),
        if legacy { Value::Null } else { qu(t.tip) },
    );
    m.insert(
        "maxFeePerGas".into(),
        if legacy { Value::Null } else { qu(t.fee_cap) },
    );
    if ty == 3 {
        m.insert("maxFeePerBlobGas".into(), qu(t.blob_fee_cap));
    }
    m.insert("value".into(), qu(t.value));
    m.insert("input".into(), hex(&t.data));
    if !legacy {
        let al: Vec<Value> = t
            .access_list
            .iter()
            .flatten()
            .map(|a| {
                json!({"address": addr(a.address),
                       "storageKeys": a.storage_keys.iter().map(|k| h256(*k)).collect::<Vec<_>>()})
            })
            .collect();
        m.insert("accessList".into(), Value::Array(al));
    }
    if ty == 3 {
        let h = t.blob_hashes.iter().flatten().map(|h| h256(*h)).collect();
        m.insert("blobVersionedHashes".into(), Value::Array(h));
    }
    if ty == 4 {
        let a = t.auths.iter().flatten().map(|a| {
            json!({"chainId": qu(a.chain_id), "address": addr(a.address), "nonce": q(a.nonce),
                   "yParity": q(u64::from(a.y)), "r": qu(a.r), "s": qu(a.s)})
        });
        m.insert("authorizationList".into(), Value::Array(a.collect()));
    }
    for k in ["v", "r", "s"] {
        m.insert(k.into(), qu(U256::ZERO));
    }
    if !legacy {
        m.insert("yParity".into(), q(0));
    }
    m.insert("hash".into(), h256(hash));
    Value::Object(m)
}

/// The fee fields of a request, each set or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fees {
    gas_price: Option<U256>,
    tip: Option<U256>,
    fee_cap: Option<U256>,
}

/// geth `setFeeDefaults` without the blob part: `london` is `IsLondon(head)`, `base_fee` the
/// head's, `suggest` `SuggestGasTipCap`.
fn fee_defaults(
    mut f: Fees,
    london: bool,
    base_fee: Option<U256>,
    suggest: impl FnOnce() -> Result<U256, RpcError>,
) -> Result<Fees, RpcError> {
    if f.gas_price.is_some() && (f.fee_cap.is_some() || f.tip.is_some()) {
        return Err(RpcError::server(
            "both gasPrice and (maxFeePerGas or maxPriorityFeePerGas) specified",
        ));
    }
    let too_low = |cap: U256, tip: U256| {
        RpcError::server(format!(
            "maxFeePerGas ({cap}) < maxPriorityFeePerGas ({tip})"
        ))
    };
    if let (None, Some(cap), Some(tip)) = (f.gas_price, f.fee_cap, f.tip) {
        // the user set both EIP-1559 fields
        if cap.is_zero() {
            return Err(RpcError::server("maxFeePerGas must be non-zero"));
        }
        if cap < tip {
            return Err(too_low(cap, tip));
        }
    } else if let Some(g) = f.gas_price {
        if g.is_zero() && london {
            return Err(RpcError::server(
                "gasPrice must be non-zero after london fork",
            ));
        }
    } else if london {
        let tip = match f.tip {
            Some(t) => t,
            None => suggest()?,
        };
        let base = base_fee.ok_or_else(|| RpcError::server("header is missing baseFee"))?;
        // twice the head's base fee leaves room for a rising fee
        let cap = f
            .fee_cap
            .unwrap_or_else(|| tip.saturating_add(base.saturating_mul(U256::from(2))));
        if cap < tip {
            return Err(too_low(cap, tip));
        }
        (f.tip, f.fee_cap) = (Some(tip), Some(cap));
    } else {
        if f.fee_cap.is_some() || f.tip.is_some() {
            return Err(RpcError::server(
                "maxFeePerGas and maxPriorityFeePerGas are not valid before London is active",
            ));
        }
        f.gas_price = Some(suggest()?);
    }
    Ok(f)
}

pub fn fill_transaction(c: &Ctx, p: &Params) -> R {
    let o = p.obj(0)?;
    for f in ["blobs", "commitments", "proofs"] {
        if o.get(f).is_some_and(|v| !v.is_null()) {
            return Err(RpcError::server(format!(
                "\"{f}\" is not supported: this node cannot build a blob sidecar"
            )));
        }
    }
    let spec = c.be.chain.spec();
    // the arguments as given (no gas cap on `gas`), and as `eth_estimateGas` takes them
    let given = crate::call_args::parse(o, 0, spec.chain_id, spec.ethereum_rules)?;
    let mut est =
        crate::call_args::parse(o, c.limits.call_gas_cap, spec.chain_id, spec.ethereum_rules)?;
    let nonnull = |k: &str| o.get(k).is_some_and(|v| !v.is_null());
    let (number, head) = c.be.chain.head();
    let hd =
        c.be.chain
            .header(head)
            .ok_or_else(|| RpcError::server("header not found"))?;
    let london = spec.london.is_active(number);

    // geth `setFeeDefaults`
    let mut blob_fee_cap = given.blob_fee_cap;
    if blob_fee_cap.is_some_and(|f| f.is_zero()) {
        return Err(RpcError::server(
            "maxFeePerBlobGas, if specified, must be non-zero",
        ));
    }
    let blob_hashes = nonnull("blobVersionedHashes").then(|| given.blob_hashes.clone());
    if blob_hashes.is_some() && blob_fee_cap.is_none() && spec.is_cancun_at(number, hd.timestamp) {
        let excess = hd.excess_blob_gas.unwrap_or(0);
        blob_fee_cap = Some(
            U256::from(crate::json::blob_base_fee(spec, hd.timestamp, excess))
                .saturating_mul(U256::from(2)),
        );
    }
    let Fees {
        gas_price,
        tip,
        fee_cap,
    } = fee_defaults(
        Fees {
            gas_price: given.gas_price,
            tip: given.max_priority_fee,
            fee_cap: given.max_fee,
        },
        london,
        hd.base_fee,
        || crate::eth::tip_cap(c),
    )?;

    let value = given.value.unwrap_or(U256::ZERO);
    let nonce = match given.nonce {
        Some(n) => n,
        None => {
            let a = given.from.unwrap_or(Address::ZERO);
            match c.be.pool.pending_nonce(a) {
                Some(n) => n,
                None => {
                    c.be.state
                        .query(head, |s| s.account(a).map_or(0, |x| x.nonce))?
                }
            }
        }
    };
    // `data` and `input` both set must be equal
    let (data, input) = (o.get("data"), o.get("input"));
    if let (Some(d), Some(i)) = (data, input) {
        if !d.is_null()
            && !i.is_null()
            && d.as_str().map(str::to_lowercase) != i.as_str().map(str::to_lowercase)
        {
            return Err(RpcError::server(
                "both \"data\" and \"input\" are set and not equal. Please use \"input\" to pass transaction call data",
            ));
        }
    }
    if let Some(h) = &blob_hashes {
        if h.is_empty() {
            return Err(RpcError::server(
                "need at least 1 blob for a blob transaction",
            ));
        }
        if h.len() > MAX_BLOBS_PER_TX {
            return Err(RpcError::server(format!(
                "too many blobs in transaction (have={}, max={MAX_BLOBS_PER_TX})",
                h.len()
            )));
        }
    }
    if given.to.is_none() {
        if blob_hashes.is_some() {
            return Err(RpcError::server("missing \"to\" in blob transaction"));
        }
        if given.data.is_empty() {
            return Err(RpcError::server(
                "contract creation without any data provided",
            ));
        }
    }
    let gas = match nonnull("gas").then_some(given.gas).flatten() {
        Some(g) => g,
        None => {
            // geth estimates with the fees just set, at the latest block
            est.gas = None;
            est.gas_price = gas_price;
            est.max_fee = fee_cap;
            est.max_priority_fee = tip;
            est.value = Some(value);
            est.blob_fee_cap = blob_fee_cap;
            crate::eth::estimate_at(c, &Params { v: &[], ..*p }, 1, &est)?
        }
    };

    let auths = nonnull("authorizationList").then(|| given.authorizations.clone());
    let t = Filled {
        chain_id: spec.chain_id,
        nonce,
        gas,
        to: given.to,
        value,
        data: given.data.clone(),
        gas_price,
        tip: tip.unwrap_or(U256::ZERO),
        fee_cap: fee_cap.unwrap_or(U256::ZERO),
        access_list: given.access_list.clone(),
        blob_fee_cap: blob_fee_cap.unwrap_or(U256::ZERO),
        blob_hashes,
        auths,
    };
    let (ty, body) = encode(&t)?;
    let raw = if ty == 0 {
        body
    } else {
        [&[ty][..], &body].concat()
    };
    let hash = keccak256(&raw);
    Ok(json!({"raw": hex(&raw), "tx": tx_json(ty, &t, hash)}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gwei(n: u64) -> U256 {
        U256::from(n) * U256::from(1_000_000_000u64)
    }

    fn fees(g: Option<U256>, tip: Option<U256>, cap: Option<U256>) -> Fees {
        Fees {
            gas_price: g,
            tip,
            fee_cap: cap,
        }
    }

    /// geth `setFeeDefaults` / `setLondonFeeDefaults`: after London the tip is the suggestion and the
    /// cap is the tip plus twice the base fee; before London the gas price is the suggestion.
    #[test]
    fn fee_defaults_follow_geth() {
        let suggest = || Ok(gwei(2));
        let base = Some(gwei(10));
        let f = fee_defaults(fees(None, None, None), true, base, suggest).unwrap();
        assert_eq!(f, fees(None, Some(gwei(2)), Some(gwei(22))));
        // a given tip stays, the cap follows it
        let f = fee_defaults(fees(None, Some(gwei(1)), None), true, base, suggest).unwrap();
        assert_eq!(f, fees(None, Some(gwei(1)), Some(gwei(21))));
        // a given cap stays, the tip is the suggestion
        let f = fee_defaults(fees(None, None, Some(gwei(50))), true, base, suggest).unwrap();
        assert_eq!(f, fees(None, Some(gwei(2)), Some(gwei(50))));
        // before London
        let f = fee_defaults(fees(None, None, None), false, None, suggest).unwrap();
        assert_eq!(f, fees(Some(gwei(2)), None, None));
        // a given gas price is kept, in both eras
        let f = fees(Some(gwei(3)), None, None);
        assert_eq!(fee_defaults(f, true, base, suggest).unwrap(), f);
        assert_eq!(fee_defaults(f, false, None, suggest).unwrap(), f);
    }

    #[test]
    fn fee_defaults_refuse_what_geth_refuses() {
        let suggest = || Ok(gwei(2));
        let text = |f, london| {
            fee_defaults(f, london, Some(gwei(1)), suggest)
                .unwrap_err()
                .message
        };
        assert_eq!(
            text(fees(Some(gwei(1)), Some(gwei(1)), None), true),
            "both gasPrice and (maxFeePerGas or maxPriorityFeePerGas) specified"
        );
        assert_eq!(
            text(fees(Some(U256::ZERO), None, None), true),
            "gasPrice must be non-zero after london fork"
        );
        assert_eq!(
            text(fees(None, Some(gwei(1)), Some(U256::ZERO)), true),
            "maxFeePerGas must be non-zero"
        );
        // a tip above the suggested cap of the other field
        assert_eq!(
            text(fees(None, Some(gwei(5)), Some(gwei(1))), true),
            format!(
                "maxFeePerGas ({}) < maxPriorityFeePerGas ({})",
                gwei(1),
                gwei(5)
            )
        );
        assert_eq!(
            text(fees(None, Some(gwei(1)), None), false),
            "maxFeePerGas and maxPriorityFeePerGas are not valid before London is active"
        );
        // London without a base fee in the header is an error, not a panic
        let e = fee_defaults(fees(None, None, None), true, None, suggest).unwrap_err();
        assert_eq!(e.message, "header is missing baseFee");
    }
}
