//! `--rpc.historical <url>`: a read below the node's history or state floor is forwarded to
//! an archive endpoint, as Nitro `--execution.rpc.classic-redirect` and op-geth
//! `--rollup.historicalrpc`. Only the reads in [`FORWARDABLE`] go, and only when the local answer
//! is the typed missing-history refusal ([`is_below_floor`]). A write, an admin call or any other
//! error is never forwarded. A transport failure keeps the local error.

use crate::types::RpcError;
use serde_json::Value;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

/// The archive side: one JSON-RPC call, the whole response object back (`result` or `error`).
pub trait Forward: Send + Sync {
    fn forward(&self, method: &str, params: &Value) -> Result<Value, String>;

    /// [`forward`](Self::forward) for a write: the error says whether the request body may have
    /// reached the upstream. The default is `Unknown` (never retried), the safe answer.
    fn forward_tx(&self, method: &str, params: &Value) -> Result<Value, TxError> {
        self.forward(method, params).map_err(TxError::Unknown)
    }
}

/// Why a forwarded write failed in transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxError {
    /// The body was never written (connect failure, endpoint busy): a retry cannot duplicate it.
    NotSent(String),
    /// The body may have been written (write or read failure, timeout): a retry could send the
    /// transaction twice.
    Unknown(String),
}

/// Calls forwarded, for `xone_rpc_historical_forward_total`.
pub static FORWARDED: AtomicU64 = AtomicU64::new(0);
/// Forwards that failed in transport (the local error was returned).
pub static FAILED: AtomicU64 = AtomicU64::new(0);

/// The reads that may be forwarded: blocks, transactions by position, receipts, logs, state and
/// traces. `eth_getTransactionReceipt` stays: its lookup reaches the history floor and answers the
/// below-floor error, which is forwarded. The by-hash transaction reads (`eth_getTransactionByHash`,
/// `eth_getRawTransactionByHash`) are not here: a pruned or unknown hash answers `null`, not a
/// below-floor error, so they would never match (and a null for a pending hash is normal, so
/// forwarding every null would flood the archive).
pub const FORWARDABLE: &[&str] = &[
    "eth_getBlockByNumber",
    "eth_getBlockByHash",
    "eth_getHeaderByNumber",
    "eth_getHeaderByHash",
    "eth_getBlockReceipts",
    "eth_getTransactionReceipt",
    "eth_getBlockTransactionCountByNumber",
    "eth_getBlockTransactionCountByHash",
    "eth_getTransactionByBlockNumberAndIndex",
    "eth_getTransactionByBlockHashAndIndex",
    "eth_getLogs",
    "eth_getBalance",
    "eth_getCode",
    "eth_getStorageAt",
    "eth_getTransactionCount",
    "eth_getProof",
    "eth_call",
    "eth_createAccessList",
    "eth_estimateGas",
    "debug_traceTransaction",
    "debug_traceBlockByNumber",
    "debug_traceBlockByHash",
    "debug_traceCall",
    "debug_getRawBlock",
    "debug_getRawHeader",
    "debug_getRawReceipts",
    "trace_block",
    "trace_transaction",
    "trace_replayTransaction",
    "trace_replayBlockTransactions",
    "trace_call",
];

/// Whether `e` is the node's refusal for a block or state below its floor.
pub fn is_below_floor(e: &RpcError) -> bool {
    e.code == 4444
        || e.message.starts_with("unsupported history")
        || e.message == "necessary historical state is not available"
}

/// The forwarder the server holds; `None` when `--rpc.historical` is unset.
#[derive(Clone, Default)]
pub struct Historical(pub Option<Arc<dyn Forward>>);

impl std::fmt::Debug for Historical {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "Historical(on)"
        } else {
            "Historical(off)"
        })
    }
}

impl Historical {
    /// The answer to send instead of the local `err` for `method`: the archive's result or its
    /// error, unchanged. `None` keeps the local error.
    pub fn retry(
        &self,
        method: &str,
        params: Option<&Value>,
        err: &RpcError,
    ) -> Option<Result<Value, RpcError>> {
        let f = self.0.as_ref()?;
        if !is_below_floor(err) || !FORWARDABLE.contains(&method) {
            return None;
        }
        let params = params.cloned().unwrap_or(Value::Array(Vec::new()));
        let resp = match f.forward(method, &params) {
            Ok(r) => r,
            Err(e) => {
                FAILED.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(target: "xone_rpc", "historical forward of {method} failed: {e}");
                return None;
            }
        };
        let out = match (resp.get("error"), resp.get("result")) {
            (Some(e), _) => Err(RpcError {
                code: e.get("code").and_then(Value::as_i64).unwrap_or(-32000),
                message: e
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("historical endpoint error")
                    .to_owned(),
                data: e.get("data").cloned(),
            }),
            (None, Some(r)) => Ok(r.clone()),
            (None, None) => {
                FAILED.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        FORWARDED.fetch_add(1, Ordering::Relaxed);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    struct Stub(Mutex<Vec<String>>, Result<Value, String>);
    impl Forward for Stub {
        fn forward(&self, method: &str, _: &Value) -> Result<Value, String> {
            self.0.lock().unwrap().push(method.to_owned());
            self.1.clone()
        }
    }

    fn pruned() -> RpcError {
        RpcError::new(-32000, "unsupported history: block 5 below floor 100")
    }

    #[test]
    fn only_a_below_floor_read_is_forwarded_and_the_answer_passes_through() {
        let stub = Arc::new(Stub(
            Mutex::new(vec![]),
            Ok(json!({"jsonrpc":"2.0","id":1,"result":"0x2a"})),
        ));
        let h = Historical(Some(stub.clone()));
        assert_eq!(
            h.retry("eth_getBalance", None, &pruned()).unwrap().unwrap(),
            json!("0x2a")
        );
        assert_eq!(
            h.retry(
                "debug_traceTransaction",
                None,
                &RpcError::new(4444, "Pruned history unavailable")
            )
            .unwrap()
            .unwrap(),
            json!("0x2a")
        );
        // the two by-hash tx reads answer null when pruned, never a below-floor error: not forwardable
        for m in ["eth_getTransactionByHash", "eth_getRawTransactionByHash"] {
            assert!(!FORWARDABLE.contains(&m));
            assert!(h.retry(m, None, &pruned()).is_none());
        }
        // a receipt read with pruned receipts answers 4444, so it is forwarded
        assert_eq!(
            h.retry(
                "eth_getTransactionReceipt",
                None,
                &RpcError::new(4444, "Pruned history unavailable")
            )
            .unwrap()
            .unwrap(),
            json!("0x2a")
        );
        // a write, an admin call and any other error stay local
        assert!(h.retry("eth_sendRawTransaction", None, &pruned()).is_none());
        assert!(h.retry("admin_addPeer", None, &pruned()).is_none());
        assert!(h
            .retry(
                "eth_getBalance",
                None,
                &RpcError::new(-32000, "header not found")
            )
            .is_none());
        assert_eq!(stub.0.lock().unwrap().len(), 3);
        assert!(Historical::default()
            .retry("eth_getBalance", None, &pruned())
            .is_none());
    }

    #[test]
    fn an_archive_error_passes_through_and_a_transport_failure_keeps_the_local_error() {
        let err = Historical(Some(Arc::new(Stub(
            Mutex::new(vec![]),
            Ok(json!({"error": {"code": -32000, "message": "missing trie node", "data": "x"}})),
        ))));
        let e = err.retry("eth_call", None, &pruned()).unwrap().unwrap_err();
        assert_eq!(
            (e.code, e.message.as_str(), e.data),
            (-32000, "missing trie node", Some(json!("x")))
        );
        let down = Historical(Some(Arc::new(Stub(
            Mutex::new(vec![]),
            Err("timed out".into()),
        ))));
        assert!(down.retry("eth_call", None, &pruned()).is_none());
    }
}
