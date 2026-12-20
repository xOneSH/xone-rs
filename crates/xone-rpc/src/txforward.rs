//! `--rpc.txforward <url>`: a transaction sent with `eth_sendRawTransaction` is also sent to
//! a trusted upstream endpoint, as op-geth `--rollup.sequencerhttp` and Nitro
//! `--execution.forwarding-target`. The local pool validates it first: a transaction the node
//! refuses is never forwarded. The upstream answer (its hash or its error) goes to the client. A
//! transport failure is retried only when the request was never sent (a connect failure), then
//! returned as an error; a failure after the body was written is returned at once, so a
//! transaction the upstream already took is not sent twice.

use crate::historical::{Forward, TxError};
use crate::types::RpcError;
use alloy_primitives::{keccak256, B256};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::Instant;

/// Attempts per transaction when the upstream cannot be reached (request never sent).
pub const ATTEMPTS: u32 = 3;

/// Upstream accepted, for `xone_rpc_tx_forward_total{result="ok"}`.
pub static OK: AtomicU64 = AtomicU64::new(0);
/// Upstream answered with an error (`result="rejected"`).
pub static REJECTED: AtomicU64 = AtomicU64::new(0);
/// Upstream not reached after [`ATTEMPTS`] (`result="failed"`).
pub static FAILED: AtomicU64 = AtomicU64::new(0);

/// The methods that forward: the raw transaction is their first parameter.
pub const METHODS: &[&str] = &["eth_sendRawTransaction"];

/// Most forwarded transactions remembered; at the cap the oldest go first.
const DUP_CAP: usize = 4096;
/// How long an accepted transaction counts as known. A retry after this runs in full, so a
/// transaction the upstream dropped or a reorg removed can be sent again.
const DUP_TTL: std::time::Duration = std::time::Duration::from_secs(30);

/// Exact duplicates the upstream already accepted: keccak of the raw bytes, upstream answer.
#[derive(Default)]
pub struct Dups(Mutex<HashMap<B256, (Instant, Value)>>);

/// The forwarder the server holds; `None` when `--rpc.txforward` is unset.
#[derive(Clone, Default)]
pub struct TxForward(pub Option<Arc<dyn Forward>>, pub Arc<Dups>);

fn key(first: Option<&Value>) -> Option<B256> {
    let s = first?.as_str()?;
    let raw = alloy_primitives::hex::decode(s).ok()?;
    Some(keccak256(raw))
}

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
    /// The upstream answer for a transaction it accepted in the last [`DUP_TTL`]: no second
    /// forward. Only a success is kept, so a refusal can be retried.
    pub fn known(&self, first: Option<&Value>) -> Option<Value> {
        let k = key(first)?;
        let m = self.1 .0.lock().ok()?;
        m.get(&k)
            .filter(|(t, _)| t.elapsed() < DUP_TTL)
            .map(|(_, v)| v.clone())
    }

    fn remember(&self, params: &Value, answer: &Value) {
        let (Some(k), Ok(mut m)) = (key(params.get(0)), self.1 .0.lock()) else {
            return;
        };
        if m.len() >= DUP_CAP {
            m.retain(|_, (t, _)| t.elapsed() < DUP_TTL);
            while m.len() >= DUP_CAP {
                let Some(old) = m.iter().min_by_key(|(_, (t, _))| *t).map(|(k, _)| *k) else {
                    break;
                };
                m.remove(&old);
            }
        }
        m.insert(k, (Instant::now(), answer.clone()));
    }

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
        if let Some(h) = self.known(params.get(0)) {
            return Ok(h);
        }
        let mut last = String::new();
        for _ in 0..ATTEMPTS {
            match f.forward_tx(method, &params) {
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
                        self.remember(&params, r);
                        return Ok(r.clone());
                    }
                    (None, None) => {
                        last = "upstream answer has no result".into();
                        break;
                    }
                },
                Err(TxError::NotSent(e)) => last = e,
                Err(TxError::Unknown(e)) => {
                    last = e;
                    break;
                }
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
    struct Stub(Mutex<u32>, Vec<Result<Value, TxError>>);
    impl Forward for Stub {
        fn forward(&self, _: &str, _: &Value) -> Result<Value, String> {
            unreachable!("a write goes through forward_tx")
        }
        fn forward_tx(&self, method: &str, params: &Value) -> Result<Value, TxError> {
            assert_eq!(method, "eth_sendRawTransaction");
            assert_eq!(params, &json!(["0xf86b"]));
            let mut n = self.0.lock().unwrap();
            let i = usize::try_from(*n).unwrap().min(self.1.len() - 1);
            *n += 1;
            self.1[i].clone()
        }
    }

    fn fwd(answers: Vec<Result<Value, TxError>>) -> (TxForward, Arc<Stub>) {
        let s = Arc::new(Stub(Mutex::new(0), answers));
        (TxForward(Some(s.clone()), Arc::default()), s)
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
    fn an_exact_duplicate_is_answered_once_and_a_failure_is_retried() {
        let (t, s) = fwd(vec![Err(TxError::NotSent("down".into())); 3]);
        let p = json!(["0xf86b"]);
        t.after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
            .unwrap_err();
        assert!(t.known(p.get(0)).is_none(), "a failure is not remembered");
        assert_eq!(*s.0.lock().unwrap(), 3);
        let (t, s) = fwd(vec![Ok(json!({"result": "0xup"}))]);
        for _ in 0..2 {
            let r = t.after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")));
            assert_eq!(r.unwrap(), json!("0xup"));
        }
        assert_eq!(
            *s.0.lock().unwrap(),
            1,
            "the duplicate is not forwarded again"
        );
        assert_eq!(t.known(Some(&json!("0xf86c"))), None, "another hash is new");
    }

    #[test]
    fn the_duplicate_cache_is_bounded() {
        let t = TxForward::default();
        for i in 0..DUP_CAP + 10 {
            t.remember(&json!([format!("0x{i:08x}")]), &json!("0x1"));
        }
        assert_eq!(t.1 .0.lock().unwrap().len(), DUP_CAP);
        assert!(t
            .known(Some(&json!(format!("0x{:08x}", DUP_CAP + 9))))
            .is_some());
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
            Err(TxError::NotSent("refused".into())),
            Err(TxError::NotSent("refused".into())),
            Ok(json!({"result": "0xup"})),
        ]);
        assert_eq!(
            t.after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
                .unwrap(),
            json!("0xup")
        );
        assert_eq!(*s.0.lock().unwrap(), 3);
        let (t, s) = fwd(vec![Err(TxError::NotSent("refused".into()))]);
        let e = t
            .after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
            .unwrap_err();
        assert!(e.message.contains("refused"));
        assert_eq!(*s.0.lock().unwrap(), ATTEMPTS);
    }

    /// A failure after the body was written is returned at once: a retry could send the
    /// transaction twice and the client would see the upstream's "already known".
    #[test]
    fn a_failure_after_the_write_is_not_retried() {
        let p = json!(["0xf86b"]);
        let (t, s) = fwd(vec![Err(TxError::Unknown("timed out".into()))]);
        let e = t
            .after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
            .unwrap_err();
        assert!(e.message.contains("timed out"));
        assert_eq!(*s.0.lock().unwrap(), 1);
        // a not-sent failure then an unknown one stops at the unknown one
        let (t, s) = fwd(vec![
            Err(TxError::NotSent("refused".into())),
            Err(TxError::Unknown("timed out".into())),
            Ok(json!({"result": "0xup"})),
        ]);
        t.after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
            .unwrap_err();
        assert_eq!(*s.0.lock().unwrap(), 2);
        // an answer with neither result nor error was still sent: no second post
        let (t, s) = fwd(vec![Ok(json!({})), Ok(json!({"result": "0xup"}))]);
        t.after_local("eth_sendRawTransaction", Some(&p), Ok(json!("0xl")))
            .unwrap_err();
        assert_eq!(*s.0.lock().unwrap(), 1);
    }
}
