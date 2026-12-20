//! geth `flatCallTracer` (`eth/tracers/native/call_flat.go`): a `callTracer` tree as the flat list
//! of Parity traces, the format of the `trace_*` namespace.

use crate::{
    api::CallFrame,
    json::{addr, h256, hex, q, qu},
};
use alloy_primitives::{Address, B256, U256};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

/// geth `tracers.Context`: where the transaction is.
#[derive(Debug, Clone, Copy, Default)]
pub struct Where {
    pub block_hash: Option<B256>,
    pub block_number: u64,
    pub tx_hash: Option<B256>,
    pub tx_index: u64,
}

/// geth `parityErrorMapping` and `parityErrorMappingStartingWith`.
fn parity_error(e: &str) -> String {
    let exact = match e {
        "contract creation code storage out of gas"
        | "out of gas"
        | "gas uint64 overflow"
        | "max code size exceeded" => Some("Out of gas"),
        "invalid jump destination" => Some("Bad jump destination"),
        "execution reverted" => Some("Reverted"),
        "return data out of bounds" => Some("Out of bounds"),
        "stack limit reached 1024 (1023)" => Some("Out of stack"),
        "precompiled failed" | "invalid input length" => Some("Built-in failed"),
        _ => None,
    };
    if let Some(p) = exact {
        return p.to_owned();
    }
    if e.starts_with("out of gas:") {
        "Out of gas".to_owned()
    } else if e.starts_with("invalid opcode") {
        "Bad instruction".to_owned()
    } else if e.starts_with("stack underflow") {
        "Stack underflow".to_owned()
    } else {
        e.to_owned()
    }
}

/// geth `flatCallTracer.OnExit` without `includePrecompiles`: CALL and STATICCALL frames to a
/// precompile are dropped (the top frame stays); geth `OnEnter`: a child frame without a value
/// (STATICCALL) gets zero.
pub fn prune(f: &CallFrame, precompiles: Option<&BTreeSet<Address>>) -> CallFrame {
    // clone the frame without its children: each child is cloned once, by the recursion below
    let mut out = shallow(f);
    out.calls = f
        .calls
        .iter()
        .filter(|c| {
            let to_pre =
                c.to.is_some_and(|t| precompiles.is_some_and(|p| p.contains(&t)));
            !(to_pre && matches!(c.kind.as_str(), "CALL" | "STATICCALL"))
        })
        .map(|c| {
            let mut c = prune(c, precompiles);
            if c.value.is_none() {
                c.value = Some(U256::ZERO);
            }
            c
        })
        .collect();
    out
}

fn shallow(f: &CallFrame) -> CallFrame {
    CallFrame {
        kind: f.kind.clone(),
        from: f.from,
        to: f.to,
        value: f.value,
        gas: f.gas,
        gas_used: f.gas_used,
        input: f.input.clone(),
        output: f.output.clone(),
        error: f.error.clone(),
        revert_reason: f.revert_reason.clone(),
        calls: Vec::new(),
        logs: f.logs.clone(),
    }
}

/// geth `flatFromNested`: the frame, then its descendants depth first, each with its
/// `traceAddress`.
pub fn flatten(f: &CallFrame, at: &[u64], convert: bool, w: &Where, out: &mut Vec<Value>) {
    let mut action = Map::new();
    let mut result = Map::new();
    let ty = match f.kind.as_str() {
        "CREATE" | "CREATE2" => {
            action.insert("creationMethod".into(), json!(f.kind.to_lowercase()));
            action.insert("from".into(), addr(f.from));
            action.insert("gas".into(), q(f.gas));
            action.insert("init".into(), hex(&f.input));
            if let Some(v) = f.value {
                action.insert("value".into(), qu(v));
            }
            if let Some(t) = f.to {
                result.insert("address".into(), addr(t));
            }
            result.insert(
                "code".into(),
                hex(f.output.as_ref().map_or(&[][..], |o| &o[..])),
            );
            result.insert("gasUsed".into(), q(f.gas_used));
            "create"
        }
        "SELFDESTRUCT" => {
            action.insert("address".into(), addr(f.from));
            if let Some(v) = f.value {
                action.insert("balance".into(), qu(v));
            }
            if let Some(t) = f.to {
                action.insert("refundAddress".into(), addr(t));
            }
            "suicide"
        }
        _ => {
            action.insert("callType".into(), json!(f.kind.to_lowercase()));
            action.insert("from".into(), addr(f.from));
            action.insert("gas".into(), q(f.gas));
            action.insert("input".into(), hex(&f.input));
            if let Some(t) = f.to {
                action.insert("to".into(), addr(t));
            }
            if let Some(v) = f.value {
                action.insert("value".into(), qu(v));
            }
            result.insert("gasUsed".into(), q(f.gas_used));
            result.insert(
                "output".into(),
                hex(f.output.as_ref().map_or(&[][..], |o| &o[..])),
            );
            "call"
        }
    };
    let mut m = Map::new();
    m.insert("action".into(), Value::Object(action));
    m.insert("blockHash".into(), w.block_hash.map_or(Value::Null, h256));
    m.insert("blockNumber".into(), json!(w.block_number));
    if let Some(e) = &f.error {
        let e = if convert { parity_error(e) } else { e.clone() };
        m.insert("error".into(), json!(e));
    }
    // the revert output carries the reason; any other failure drops the result
    let keep = ty != "suicide" && f.error.as_deref().is_none_or(|e| e == "execution reverted");
    if keep {
        m.insert("result".into(), Value::Object(result));
    }
    m.insert("subtraces".into(), json!(f.calls.len()));
    m.insert("traceAddress".into(), json!(at));
    m.insert(
        "transactionHash".into(),
        w.tx_hash.map_or(Value::Null, h256),
    );
    m.insert("transactionPosition".into(), json!(w.tx_index));
    m.insert("type".into(), json!(ty));
    out.push(Value::Object(m));
    for (i, c) in f.calls.iter().enumerate() {
        let mut child = at.to_vec();
        child.push(u64::try_from(i).unwrap_or(u64::MAX));
        flatten(c, &child, convert, w, out);
    }
}

/// The flat traces of one transaction's call tree.
pub fn flat(
    f: &CallFrame,
    precompiles: Option<&BTreeSet<Address>>,
    convert: bool,
    w: &Where,
) -> Vec<Value> {
    let mut out = Vec::new();
    flatten(&prune(f, precompiles), &[], convert, w, &mut out);
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use alloy_primitives::Bytes;

    fn frame(kind: &str, to: u8, calls: Vec<CallFrame>) -> CallFrame {
        CallFrame {
            kind: kind.into(),
            from: Address::with_last_byte(0xaa),
            to: Some(Address::with_last_byte(to)),
            value: (kind != "STATICCALL").then_some(U256::from(1u64)),
            gas: 100,
            gas_used: 10,
            input: Bytes::from_static(&[1, 2]),
            output: Some(Bytes::from_static(&[3])),
            calls,
            ..CallFrame::default()
        }
    }

    #[test]
    fn a_tree_flattens_depth_first_without_precompile_calls() {
        let tree = frame(
            "CALL",
            0xbb,
            vec![
                frame("STATICCALL", 0x01, vec![]),
                frame("STATICCALL", 0xcc, vec![frame("CALL", 0xdd, vec![])]),
            ],
        );
        let pre = BTreeSet::from([Address::with_last_byte(1)]);
        let w = Where {
            block_number: 7,
            tx_index: 2,
            ..Where::default()
        };
        let out = flat(&tree, Some(&pre), true, &w);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0]["subtraces"], json!(1));
        assert_eq!(out[1]["traceAddress"], json!([0]));
        assert_eq!(out[1]["action"]["callType"], json!("staticcall"));
        assert_eq!(out[1]["action"]["value"], json!("0x0"));
        assert_eq!(out[2]["traceAddress"], json!([0, 0]));
        assert_eq!(out[2]["transactionPosition"], json!(2));
        assert_eq!(out[0]["result"]["output"], json!("0x03"));
    }

    #[test]
    fn errors_are_converted_and_a_halt_drops_the_result() {
        let mut f = frame("CALL", 0xbb, vec![]);
        f.error = Some("out of gas".into());
        let out = flat(&f, None, true, &Where::default());
        assert_eq!(out[0]["error"], json!("Out of gas"));
        assert!(out[0].get("result").is_none());
        f.error = Some("execution reverted".into());
        let out = flat(&f, None, true, &Where::default());
        assert_eq!(out[0]["error"], json!("Reverted"));
        assert!(out[0].get("result").is_some());
    }
}
