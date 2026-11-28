//! #2306 `--rpc.txforward <url>`: a transaction sent with `eth_sendRawTransaction` is also sent to
//! a trusted upstream endpoint, as op-geth `--rollup.sequencerhttp` and Nitro
//! `--execution.forwarding-target`. The local pool validates it first: a transaction the node
//! refuses is never forwarded. The upstream answer (its hash or its error) goes to the client. A
//! transport failure is retried, then returned as an error.

use crate::historical::Forward;
use crate::types::RpcError;
use serde_json::Value;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

/// Attempts per transaction when the upstream cannot be reached.
pub const ATTEMPTS: u32 = 3;

/// Upstream accepted, for `xone_rpc_tx_forward_total{result="ok"}`.
pub static OK: AtomicU64 = AtomicU64::new(0);
/// Upstream answered with an error (`result="rejected"`).
pub static REJECTED: AtomicU64 = AtomicU64::new(0);
/// Upstream not reached after [`ATTEMPTS`] (`result="failed"`).
pub static FAILED: AtomicU64 = AtomicU64::new(0);

/// The methods that forward: the raw transaction is their first parameter.
pub const METHODS: &[&str] = &["eth_sendRawTransaction"];

/// The forwarder the server holds; `None` when `--rpc.txforward` is unset.
#[derive(Clone, Default)]
pub struct TxForward(pub Option<Arc<dyn Forward>>);

impl std::fmt::Debug for TxForward {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "TxForward(on)"
        } else {
            "TxForward(off)"
        })
    }
}

impl TxForward {
    /// The answer for `method` after the local pool gave `local`. Off, another method or a local
    /// refusal: `local` unchanged.
    pub fn after_local(
        &self,
        method: &str,
        params: Option<&Value>,
        local: Result<Value, RpcError>,
    ) -> Result<Value, RpcError> {
        let Some(f) = self.0.as_ref() else {
            return local;
        };
        if local.is_err() || !METHODS.contains(&method) {
            return local;
        }
        let params = params.cloned().unwrap_or(Value::Array(Vec::new()));
        let mut last = String::new();
        for _ in 0..ATTEMPTS {
            match f.forward(method, &params) {
                Ok(resp) => match (resp.get("error"), resp.get("result")) {
                    (Some(e), _) => {
                        REJECTED.fetch_add(1, Ordering::Relaxed);
                        return Err(RpcError {
                            code: e.get("code").and_then(Value::as_i64).unwrap_or(-32000),
                            message: e
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("upstream rejected the transaction")
                                .to_owned(),
                            data: e.get("data").cloned(),
                        });
                    }
                    (None, Some(r)) => {
                        OK.fetch_add(1, Ordering::Relaxed);
                        return Ok(r.clone());
                    }
                    (None, None) => last = "upstream answer has no result".into(),
                },
                Err(e) => last = e,
            }
        }
        FAILED.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(target: "xone_rpc", "transaction forward failed: {last}");
        Err(RpcError::new(
            -32000,
            format!("transaction forward failed: {last}"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    struct Stub(Mutex<u32>, Vec<Result<Value, String>>);
    impl Forward for Stub {
        fn forward(&self, method: &str, params: &Value) -> Result<Value, String> {
            assert_eq!(method, "eth_sendRawTransaction");
            assert_eq!(params, &json!(["0xf86b"]));
            let mut n = self.0.lock().unwrap();
            let i = usize::try_from(*n).unwrap().min(self.1.len() - 1);
            *n += 1;
            self.1[i].clone()
        }
    }

    fn fwd(answers: Vec<Result<Value, String>>) -> (TxForward, Arc<Stub>) {
        let s = Arc::new(Stub(Mutex::new(0), answers));
        (TxForward(Some(s.clone())), s)
    }

    #[test]
    fn an_accepted_transaction_is_forwarded_and_the_upstream_hash_returned() {
        let (t, s) = fwd(vec![Ok(json!({"result": "0xup"}))]);
        let p = json!(["0xf86b"]);
        let r = t.after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xlocal")));
        assert_eq!(r.unwrap(), json!("0xup"));
        assert_eq!(*s.0.lock().unwrap(), 1);
    }

    #[test]
    fn a_local_refusal_or_another_method_is_not_forwarded() {
        let (t, s) = fwd(vec![Ok(json!({"result": "0xup"}))]);
        let p = json!(["0xf86b"]);
        let bad = t.after_local(
            "eth_sendRawTransaction",
            Some(&p),
            Err(RpcError::new(-32000, "nonce too low")),
        );
        assert_eq!(bad.unwrap_err().message, "nonce too low");
        assert_eq!(
            t.after_local("eth_chainId", Some(&p), Ok(json!("0x32")))
                .unwrap(),
            json!("0x32")
        );
        assert_eq!(*s.0.lock().unwrap(), 0);
        assert_eq!(
            TxForward::default()
                .after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xlocal")))
                .unwrap(),
            json!("0xlocal")
        );
    }

    #[test]
    fn an_upstream_error_passes_through_and_a_transport_failure_is_retried_then_returned() {
        let p = json!(["0xf86b"]);
        let (t, _) = fwd(vec![Ok(
            json!({"error": {"code": -32000, "message": "already known"}}),
        )]);
        let e = t
            .after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
            .unwrap_err();
        assert_eq!((e.code, e.message.as_str()), (-32000, "already known"));
        // two transport failures, then an answer
        let (t, s) = fwd(vec![
            Err("refused".into()),
            Err("refused".into()),
            Ok(json!({"result": "0xup"})),
        ]);
        assert_eq!(
            t.after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
                .unwrap(),
            json!("0xup")
        );
        assert_eq!(*s.0.lock().unwrap(), 3);
        let (t, s) = fwd(vec![Err("timed out".into())]);
        let e = t
            .after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
            .unwrap_err();
        assert!(e.message.contains("timed out"));
        assert_eq!(*s.0.lock().unwrap(), ATTEMPTS);
    }
}
