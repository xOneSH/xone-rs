//! `--rpc.historical`: the archive client behind [`xone_rpc::historical`]. One HTTP(S) POST
//! per call over [`crate::observe::wire`], at most [`MAX_IN_FLIGHT`] at a time, [`TIMEOUT`] each.
//! Plain HTTP is accepted on a loopback host only: the answers are passed to callers unverified.

use std::{
    io::Write,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use serde_json::{json, Value};

use crate::observe::wire;
use xone_rpc::historical::TxError;

/// Forwards running at once; a call over the cap keeps the local error.
pub const MAX_IN_FLIGHT: usize = 8;
/// Connect and read timeout of one forward.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// Largest archive answer read.
const MAX_ANSWER: u64 = 64 << 20;

/// The parsed URL, or why it is refused.
pub fn check_url(url: &str) -> Result<wire::Target, String> {
    let t = wire::parse_target(url, ["https", "http"], "/")?;
    let loopback = matches!(t.host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]");
    if !t.tls && !loopback {
        return Err(format!(
            "{url}: plain http is accepted on a loopback host only"
        ));
    }
    Ok(t)
}

pub struct Archive {
    target: wire::Target,
    in_flight: AtomicUsize,
}

impl Archive {
    pub fn new(url: &str) -> Result<Self, String> {
        Self::for_flag(url, "--rpc.historical")
    }

    /// The same client for another flag (`--rpc.txforward`); errors name `flag`.
    pub fn for_flag(url: &str, flag: &str) -> Result<Self, String> {
        Ok(Self {
            target: check_url(url).map_err(|e| format!("{flag}: {e}"))?,
            in_flight: AtomicUsize::new(0),
        })
    }

    fn post(&self, body: &str) -> Result<Value, TxError> {
        let t = &self.target;
        let (mut s, tcp) =
            wire::connect(t, true, TIMEOUT).map_err(|e| TxError::NotSent(e.to_string()))?;
        tcp.set_read_timeout(Some(TIMEOUT))
            .map_err(|e| TxError::NotSent(e.to_string()))?;
        tcp.set_write_timeout(Some(TIMEOUT))
            .map_err(|e| TxError::NotSent(e.to_string()))?;
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            t.path,
            t.host,
            body.len()
        );
        // From here the upstream may hold the body: every failure is `Unknown`.
        s.write_all(req.as_bytes())
            .map_err(|e| TxError::Unknown(e.to_string()))?;
        let raw = super::gaprpc::read_answer(&mut s, MAX_ANSWER, TIMEOUT * 3)
            .map_err(TxError::Unknown)?;
        super::gaprpc::http_json(&raw).map_err(TxError::Unknown)
    }
}

impl xone_rpc::historical::Forward for Archive {
    fn forward(&self, method: &str, params: &Value) -> Result<Value, String> {
        self.forward_tx(method, params).map_err(|e| match e {
            TxError::NotSent(m) | TxError::Unknown(m) => m,
        })
    }

    fn forward_tx(&self, method: &str, params: &Value) -> Result<Value, TxError> {
        if self.in_flight.fetch_add(1, Ordering::AcqRel) >= MAX_IN_FLIGHT {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            return Err(TxError::NotSent("upstream endpoint busy".into()));
        }
        let body =
            json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let r = self.post(&body);
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use xone_rpc::historical::Forward;

    #[test]
    fn only_https_or_loopback_http_is_accepted() {
        assert!(check_url("https://archive.example.org/rpc").is_ok());
        assert!(check_url("http://127.0.0.1:8545").is_ok());
        assert!(check_url("http://localhost:8545").is_ok());
        assert!(check_url("http://archive.example.org").is_err());
        assert!(check_url("ftp://x").is_err());
    }

    /// A stub archive on loopback answers one call; the response object comes back whole.
    #[test]
    fn a_call_reaches_a_stub_archive() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).unwrap();
            let req: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(req["method"], "eth_getBalance");
            let out = r#"{"jsonrpc":"2.0","id":1,"result":"0x2a"}"#;
            let mut s = s;
            write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len()).unwrap();
        });
        let a = Archive::new(&format!("http://127.0.0.1:{port}")).unwrap();
        let v = a
            .forward("eth_getBalance", &json!(["0x00", "0x1"]))
            .unwrap();
        assert_eq!(v["result"], "0x2a");
        srv.join().unwrap();
        // nothing listens now: a transport error, never a made-up answer
        assert!(a.forward("eth_getBalance", &json!([])).is_err());
    }
}
