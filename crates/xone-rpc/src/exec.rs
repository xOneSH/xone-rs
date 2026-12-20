//! The executor's answers to `eth_call`, `eth_estimateGas` and `eth_createAccessList` in the RPC
//! types, on any state view: one mapping for the node and for the parity harness.

use crate::{
    api::{
        AccessListOut, AccessTuple, CallFrame, CallLog, CallOutput, CallRequest, PreAccount,
        TraceOut, Tracer,
    },
    types::RpcError,
};
use alloy_primitives::{Address, U256};
use std::sync::atomic::AtomicBool;
use xone_chainspec::ChainSpec;
use xone_executor::trace::{Frame, StructConfig, TraceKind, TxTrace};
use xone_executor::{
    call::{revert_message, CallMsg, CallStatus, EstimateError},
    Env,
};
use xone_primitives::Header;
use xone_state::StateRead;

/// geth `TransactionArgs.ToMessage` for a call.
pub fn call_msg(req: &CallRequest) -> CallMsg {
    CallMsg {
        // geth `TransactionArgs.from`: the zero address when absent
        from: req.from.unwrap_or(Address::ZERO),
        to: req.to,
        // below 21000 means "not given" to the estimator
        gas: req.gas.unwrap_or(0),
        gas_price: req.gas_price,
        max_fee: req.max_fee,
        max_priority_fee: req.max_priority_fee,
        value: req.value.unwrap_or(U256::ZERO),
        data: req.data.clone(),
        overrides: req.overrides.clone(),
        // geth `TransactionArgs.AccessList`: part of the message when given
        access_list: req
            .access_list
            .iter()
            .flatten()
            .map(|t| (t.address, t.storage_keys.clone()))
            .collect(),
        blob_fee_cap: req.blob_fee_cap,
        blob_hashes: req.blob_hashes.clone(),
        authorizations: req.authorizations.clone(),
        pq: req.pq,
    }
}

/// An executor error as geth words it: `wrap` is geth's text for an error of the message itself;
/// a refused override is reported before the message runs, so its text stands alone.
fn message_err(e: xone_executor::call::CallError, wrap: impl FnOnce(String) -> String) -> RpcError {
    match e {
        xone_executor::call::CallError::Override(m) => RpcError::server(m),
        e => RpcError::server(wrap(e.to_string())),
    }
}

/// geth `DoCall` on `view`, the state after `header`.
pub fn call<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    req: &CallRequest,
    cancel: &AtomicBool,
) -> Result<CallOutput, RpcError> {
    let msg = call_msg(req);
    let res = xone_executor::call::call_cancellable(spec, view, header, env, &msg, cancel)
        // geth `applyMessageWithEVM`
        .map_err(|e| message_err(e, |t| format!("err: {t} (supplied gas {})", msg.gas)))?;
    let error = match res.status {
        CallStatus::Success => None,
        CallStatus::Revert => Some(revert_message(&res.output)),
        CallStatus::Halt(h) => Some(h),
    };
    Ok(CallOutput {
        output: res.output,
        gas_used: res.gas_used,
        error,
    })
}

/// [`call`] with every state, code and ancestor read recorded (`proof_call`). Input errors
/// fail as `eth_call` fails; a revert or halt is in the result.
pub fn spy_call<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    req: &CallRequest,
    cancel: &AtomicBool,
) -> Result<
    (
        xone_executor::call::CallResult,
        xone_executor::witness::CallReads,
    ),
    RpcError,
> {
    let msg = call_msg(req);
    xone_executor::witness::spy_call(spec, view, header, env, &msg, cancel)
        .map_err(|e| message_err(e, |t| format!("err: {t} (supplied gas {})", msg.gas)))
}

/// geth `DoEstimateGas` on `view`, capped at `gas_cap` (0: no cap).
pub fn estimate_gas<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    req: &CallRequest,
    gas_cap: u64,
    cancel: &AtomicBool,
) -> Result<u64, RpcError> {
    let msg = call_msg(req);
    xone_executor::call::estimate_gas(spec, view, header, env, &msg, gas_cap, cancel).map_err(|e| {
        match e {
            // geth `newRevertError`: code 3, the reason in the message, the output in `data`
            EstimateError::Reverted(data) => RpcError {
                code: 3,
                message: revert_message(&data),
                data: Some(serde_json::Value::String(format!(
                    "0x{}",
                    alloy_primitives::hex::encode(&data)
                ))),
            },
            EstimateError::Failed(m) => RpcError::server(m),
        }
    })
}

/// [`estimate_gas`] without geth's error ratio (GraphQL `estimateGas`).
pub fn estimate_gas_exact<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    req: &CallRequest,
    gas_cap: u64,
    cancel: &AtomicBool,
) -> Result<u64, RpcError> {
    let msg = call_msg(req);
    xone_executor::call::estimate_gas_exact(spec, view, header, env, &msg, gas_cap, cancel).map_err(
        |e| {
            match e {
                // geth `newRevertError`: code 3, the reason in the message, the output in `data`
                EstimateError::Reverted(data) => RpcError {
                    code: 3,
                    message: revert_message(&data),
                    data: Some(serde_json::Value::String(format!(
                        "0x{}",
                        alloy_primitives::hex::encode(&data)
                    ))),
                },
                EstimateError::Failed(m) => RpcError::server(m),
            }
        },
    )
}

/// geth `AccessList` on `view`.
pub fn create_access_list<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    req: &CallRequest,
    cancel: &AtomicBool,
) -> Result<AccessListOut, RpcError> {
    let msg = call_msg(req);
    // the executor gives geth's "failed to apply transaction: <hash> err: <err>"
    let (list, res) =
        xone_executor::call::create_access_list(spec, view, header, env, &msg, cancel)
            .map_err(|e| RpcError::server(e.to_string()))?;
    Ok(AccessListOut {
        access_list: list
            .into_iter()
            .map(|(address, storage_keys)| AccessTuple {
                address,
                storage_keys,
            })
            .collect(),
        gas_used: res.gas_used,
        error: match res.status {
            CallStatus::Success => None,
            CallStatus::Revert => Some("execution reverted".to_owned()),
            CallStatus::Halt(h) => Some(h),
        },
    })
}

pub(crate) fn frame(f: Frame) -> CallFrame {
    CallFrame {
        kind: f.kind.to_owned(),
        from: f.from,
        to: f.to,
        value: f.value,
        gas: f.gas,
        gas_used: f.gas_used,
        input: f.input,
        output: f.output,
        error: f.error,
        revert_reason: f.revert_reason,
        calls: f.calls.into_iter().map(frame).collect(),
        logs: f
            .logs
            .into_iter()
            .map(|l| CallLog {
                address: l.address,
                topics: l.topics,
                data: l.data,
                position: l.position,
                index: l.index,
            })
            .collect(),
    }
}

fn accounts(
    m: std::collections::BTreeMap<Address, xone_executor::trace::PreAccount>,
) -> std::collections::BTreeMap<Address, PreAccount> {
    m.into_iter()
        .map(|(a, x)| {
            (
                a,
                PreAccount {
                    code_hash: x.code_hash,
                    balance: x.balance,
                    nonce: x.nonce,
                    code: x.code,
                    storage: x.storage,
                },
            )
        })
        .collect()
}

/// The executor's trace as the RPC layer's type.
pub fn trace_out(t: TxTrace) -> TraceOut {
    match t {
        TxTrace::Call(f) => TraceOut::Call(frame(f)),
        TxTrace::Struct(r) => TraceOut::Struct(r),
        TxTrace::Opcodes(r) => TraceOut::Opcodes(r),
        TxTrace::Console(r) => TraceOut::Console(r),
        TxTrace::Keccak(r) => TraceOut::Keccak(r),
        TxTrace::Erc7562(r) => TraceOut::Erc7562(r),
        TxTrace::Prestate { pre, post } => TraceOut::Prestate {
            pre: accounts(pre),
            post: post.map(accounts),
        },
    }
}

pub fn trace_kind(t: &Tracer) -> TraceKind {
    trace_kind_with(t, false)
}

/// Whether the struct logger follows the XDC rules on `spec`: a chain with XDPoS parameters
/// that is not run under the Ethereum rules.
pub fn xdc_struct_rules(spec: &ChainSpec) -> bool {
    !spec.ethereum_rules && spec.xdpos.epoch > 0
}

/// [`trace_kind`] for a run on `spec`: the struct logger marks faults as the chain's reference
/// client does.
pub fn trace_kind_for(spec: &ChainSpec, t: &Tracer) -> TraceKind {
    trace_kind_with(t, xdc_struct_rules(spec))
}

fn trace_kind_with(t: &Tracer, xdc: bool) -> TraceKind {
    match *t {
        Tracer::Call {
            only_top_call,
            with_log,
        } => TraceKind::Call {
            only_top_call,
            with_log,
        },
        Tracer::Prestate(cfg) => TraceKind::Prestate(cfg),
        Tracer::Opcodes => TraceKind::Opcodes,
        Tracer::Console => TraceKind::Console,
        Tracer::Keccak => TraceKind::Keccak,
        Tracer::Erc7562(c) => TraceKind::Erc7562(c),
        Tracer::Struct {
            enable_memory,
            disable_stack,
            disable_storage,
            enable_return_data,
            ..
        } => TraceKind::Struct(StructConfig {
            enable_memory,
            disable_stack,
            disable_storage,
            enable_return_data,
            xdc_fault_marking: xdc,
        }),
    }
}

/// geth `TraceCall` on `view`: the message runs as `eth_call` does, traced. The call object is
/// already decoded with `--rpc.gascap` (`call_args::parse`).
pub fn trace_call<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    header: &Header,
    env: &E,
    req: &CallRequest,
    tracer: &Tracer,
) -> Result<TraceOut, RpcError> {
    let msg = call_msg(req);
    let (_, t) = xone_executor::call::call_traced(
        spec,
        view,
        header,
        env,
        &msg,
        trace_kind_for(spec, tracer),
    )
    // geth `TraceCall` wraps the message error
    .map_err(|e| message_err(e, |t| format!("tracing failed: {t}")))?;
    Ok(trace_out(t))
}
