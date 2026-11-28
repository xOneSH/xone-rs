//! Bundle and private-transaction methods (#2240).
//!
//! `eth_sendRawTransactionConditional` (op-geth `internal/sequencerapi/api.go`, reth's
//! `L2EthApiExt`) checks the conditional and then submits the transaction as
//! `eth_sendRawTransaction` does. The conditional is `knownAccounts` (a storage root, or slot
//! values), `blockNumberMin/Max` and `timestampMin/Max`. Its cost is capped at 1000 (-32005). The
//! header and state checks run against the head, and the state check also against the head's
//! parent (-32003). As in op-geth without a sequencer, the conditional is checked on submission
//! only; the pool does not carry it to inclusion.
//!
//! The relay methods have no builder to hand a bundle to on this node: `eth_sendBundle`,
//! `eth_cancelBundle`, `mev_sendBundle`, `eth_sendPrivateTransaction`,
//! `eth_sendPrivateRawTransaction` and `eth_cancelPrivateTransaction`. reth declares them without
//! serving them, and here they answer a typed refusal rather than "method not found".

use crate::{
    server::{Cost, Ctx, Registry},
    types::{parse_hash, Params, RpcError, R},
};
use alloy_primitives::{Address, B256};
use alloy_trie::EMPTY_ROOT_HASH;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// op-geth `params.TransactionConditionalMaxCost`.
const MAX_COST: usize = 1000;
const REJECTED: i64 = -32003;
const COST_EXCEEDED: i64 = -32005;

enum Known {
    Root(B256),
    Slots(BTreeMap<B256, B256>),
}

#[derive(Default)]
struct Conditional {
    known: BTreeMap<Address, Known>,
    block_min: Option<u64>,
    block_max: Option<u64>,
    time_min: Option<u64>,
    time_max: Option<u64>,
}

/// `math.HexOrDecimal256` / `HexOrDecimal64`: a hex string, a decimal string or a JSON number.
fn hex_or_decimal(v: &Value, what: &str) -> Result<u64, RpcError> {
    let bad = || RpcError::invalid_params(format!("invalid argument 1: invalid {what}"));
    match v {
        Value::Number(n) => n.as_u64().ok_or_else(bad),
        Value::String(s) => match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            Some(h) => u64::from_str_radix(h, 16).map_err(|_| bad()),
            None => s.parse().map_err(|_| bad()),
        },
        _ => Err(bad()),
    }
}

fn parse_conditional(v: &Map<String, Value>) -> Result<Conditional, RpcError> {
    let mut c = Conditional::default();
    if let Some(k) = v.get("knownAccounts").filter(|k| !k.is_null()) {
        let k = k
            .as_object()
            .ok_or_else(|| RpcError::invalid_params("invalid argument 1: knownAccounts"))?;
        for (a, want) in k {
            let a: Address = crate::types::parse_address(a)?;
            let known = match want {
                Value::String(s) => Known::Root(parse_hash(s)?),
                Value::Object(m) => Known::Slots(
                    m.iter()
                        .map(|(k, v)| {
                            let v = v.as_str().ok_or_else(|| {
                                RpcError::invalid_params("invalid argument 1: slot value")
                            })?;
                            Ok((parse_hash(k)?, parse_hash(v)?))
                        })
                        .collect::<Result<_, RpcError>>()?,
                ),
                _ => {
                    return Err(RpcError::invalid_params(
                        "invalid argument 1: knownAccounts",
                    ))
                }
            };
            c.known.insert(a, known);
        }
    }
    let field = |k: &str| {
        v.get(k)
            .filter(|x| !x.is_null())
            .map(|x| hex_or_decimal(x, k))
            .transpose()
    };
    c.block_min = field("blockNumberMin")?;
    c.block_max = field("blockNumberMax")?;
    c.time_min = field("timestampMin")?;
    c.time_max = field("timestampMax")?;
    Ok(c)
}

impl Conditional {
    /// op-geth `TransactionConditional.Cost`.
    fn cost(&self) -> usize {
        let mut cost = 0;
        for k in self.known.values() {
            cost += 1 + match k {
                Known::Root(_) => 1,
                Known::Slots(s) => s.len(),
            };
        }
        cost += usize::from(self.block_min.is_some() || self.block_max.is_some());
        cost += usize::from(self.time_min.is_some() || self.time_max.is_some());
        cost
    }

    fn validate(&self) -> Result<(), String> {
        if matches!((self.block_min, self.block_max), (Some(a), Some(b)) if a > b) {
            return Err("block number minimum constraint must be less than the maximum".into());
        }
        if matches!((self.time_min, self.time_max), (Some(a), Some(b)) if a > b) {
            return Err("timestamp minimum constraint must be less than the maximum".into());
        }
        Ok(())
    }

    /// op-geth `Header.CheckTransactionConditional`.
    fn check_header(&self, number: u64, time: u64) -> Result<(), String> {
        if self.block_min.is_some_and(|m| m > number) {
            return Err("failed block number minimum constraint".into());
        }
        if self.block_max.is_some_and(|m| m < number) {
            return Err("failed block number maximmum constraint".into());
        }
        if self.time_min.is_some_and(|m| m > time) {
            return Err("failed timestamp minimum constraint".into());
        }
        if self.time_max.is_some_and(|m| m < time) {
            return Err("failed timestamp maximum constraint".into());
        }
        Ok(())
    }

    /// op-geth `StateDB.CheckTransactionConditional`.
    /// `root` gives the true storage root of an account from its row's (GAP-1233).
    fn check_state(
        &self,
        s: &dyn xone_state::StateRead,
        root: &dyn Fn(Address, B256) -> B256,
    ) -> Result<(), String> {
        for (a, k) in &self.known {
            match k {
                Known::Root(want) => {
                    let got = s
                        .account(*a)
                        .map(|x| root(*a, x.storage_root))
                        .filter(|r| !r.is_zero())
                        .unwrap_or(EMPTY_ROOT_HASH);
                    if got != *want {
                        return Err(format!(
                            "failed account storage root constraint. Got {got:#x}, Expected {want:#x}"
                        ));
                    }
                }
                Known::Slots(slots) => {
                    for (key, want) in slots {
                        let got = B256::from(s.storage(*a, *key).to_be_bytes::<32>());
                        if got != *want {
                            return Err(format!(
                                "failed account storage slot key {key:#x} constraint. Got {got:#x}, Expected {want:#x}"
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn rejected(msg: String) -> RpcError {
    RpcError::new(REJECTED, msg)
}

fn send_conditional(c: &Ctx, p: &Params) -> R {
    let cond = match p.opt(1) {
        Some(Value::Object(m)) => parse_conditional(m)?,
        None | Some(Value::Null) => Conditional::default(),
        Some(_) => {
            return Err(RpcError::invalid_params(
                "invalid argument 1: expected an object",
            ))
        }
    };
    let cost = cond.cost();
    if cost > MAX_COST {
        return Err(RpcError::new(
            COST_EXCEEDED,
            format!("conditional cost, {cost}, exceeded max: {MAX_COST}"),
        ));
    }
    cond.validate()
        .map_err(|e| rejected(format!("failed conditional validation: {e}")))?;
    let (_, head) = c.be.chain.head();
    let h =
        c.be.chain
            .header(head)
            .ok_or_else(|| RpcError::server("head header not found"))?;
    cond.check_header(h.number, h.timestamp)
        .map_err(|e| rejected(format!("failed header check: {e}")))?;
    // the storage roots are read after the state view is released: a proof takes the store again
    let roots = |block: B256| {
        let mut m = std::collections::HashMap::new();
        for (a, _) in cond
            .known
            .iter()
            .filter(|(_, k)| matches!(k, Known::Root(_)))
        {
            if let Ok(Some(x)) = c.be.state.query(block, |s| s.account(*a)) {
                m.insert(*a, crate::eth::storage_root(c, block, *a, x.storage_root));
            }
        }
        m
    };
    let (at_head, at_parent) = (roots(head), roots(h.parent_hash));
    c.be.state
        .query(head, |s| {
            cond.check_state(s, &|a, row| at_head.get(&a).copied().unwrap_or(row))
        })?
        .map_err(|e| rejected(format!("failed state check: {e}")))?;
    c.be.state
        .query(h.parent_hash, |s| {
            cond.check_state(s, &|a, row| at_parent.get(&a).copied().unwrap_or(row))
        })?
        .map_err(|e| {
            rejected(format!(
                "failed parent block {:#x} state check: {e}",
                h.parent_hash
            ))
        })?;
    crate::eth::send_raw(c, p)
}

pub fn register(r: &mut Registry) {
    r.add(
        "eth_sendRawTransactionConditional",
        Cost::C1,
        send_conditional,
    );
    let no_builder = |_: &Ctx, _: &Params| -> R {
        Err(RpcError::server(
            "not supported: this node does not relay bundles or private transactions to a block builder",
        ))
    };
    for m in [
        "eth_sendBundle",
        "eth_cancelBundle",
        "eth_sendPrivateTransaction",
        "eth_sendPrivateRawTransaction",
        "eth_cancelPrivateTransaction",
    ] {
        r.add(m, Cost::C0, no_builder);
    }
}

/// `mev_sendBundle` (opt-in `mev` namespace): refused like `eth_sendBundle`.
pub fn register_mev(r: &mut Registry) {
    r.add("mev_sendBundle", Cost::C0, |_, _| {
        Err(RpcError::server(
            "not supported: this node does not relay bundles to a block builder",
        ))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cond(v: Value) -> Conditional {
        parse_conditional(v.as_object().unwrap()).unwrap()
    }

    #[test]
    fn cost_and_header_checks_follow_op_geth() {
        let a = "0x00000000000000000000000000000000000000aa";
        let c = cond(json!({
            "knownAccounts": {a: format!("{EMPTY_ROOT_HASH:#x}")},
            "blockNumberMin": "0x5", "blockNumberMax": 10, "timestampMin": "100"
        }));
        assert_eq!(c.cost(), 2 + 1 + 1);
        assert!(c.check_header(5, 100).is_ok());
        assert_eq!(
            c.check_header(4, 100).unwrap_err(),
            "failed block number minimum constraint"
        );
        assert_eq!(
            c.check_header(11, 100).unwrap_err(),
            "failed block number maximmum constraint"
        );
        assert_eq!(
            c.check_header(6, 99).unwrap_err(),
            "failed timestamp minimum constraint"
        );
        let slots = cond(
            json!({"knownAccounts": {a: {format!("{:#x}", B256::ZERO): format!("{:#x}", B256::ZERO)}}}),
        );
        assert_eq!(slots.cost(), 2);
        let bad = cond(json!({"blockNumberMin": 3, "blockNumberMax": 2}));
        assert!(bad.validate().is_err());
    }
}
