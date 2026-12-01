//! Reference custody service: the server side of the remote-signer envelope
//! (`docs/ops/remote-signer.md`) over a pluggable [`KeyBackend`].
//!
//! The backend only turns a 32-byte digest into a raw 64-byte `r || s` (any `s`; PKCS#11
//! `CKM_ECDSA` and a KMS give that). Low-S and the recovery id are done here, in software, and
//! checked against the backend's address before a signature leaves the process.
//!
//! The service ratchets and persists the fence token per key (file and directory fsynced
//! before the key is used). The wire carries no height or round, so the anti-equivocation
//! record (ADR-010) stays in the node's safety unit; the service cannot re-derive it.
//! Plain HTTP only; run it on loopback or behind a TLS terminator until `--tls` lands.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use alloy_primitives::{hex, Address, B256};
use secp256k1::ecdsa::Signature as Secp256k1Sig;
use serde::Deserialize;
use xone_primitives::{ecrecover, AlgorithmId, CryptoError, Signature};

use crate::remote::{domain_from_tag, ENVELOPE_VERSION, HEALTH_PATH, PUBLIC_KEYS_PATH};

#[cfg(feature = "pkcs11")]
pub mod pkcs11;

/// A key that signs digests without revealing itself.
pub trait KeyBackend: Send + Sync {
    /// The XDC address of the key this backend signs with.
    fn address(&self) -> Address;
    /// Raw `r || s` over `digest`; `s` may be high.
    fn sign_rs(&self, digest: &B256) -> Result<[u8; 64], CryptoError>;
}

/// Low-S normalise `rs`, find `v` by recovery and require it to be `want`.
pub fn finish_signature(
    digest: &B256,
    rs: &[u8; 64],
    want: Address,
) -> Result<Signature, CryptoError> {
    let mut sig = Secp256k1Sig::from_compact(rs).map_err(|_| CryptoError::Sign)?;
    sig.normalize_s();
    let mut bytes = [0u8; 65];
    bytes[..64].copy_from_slice(&sig.serialize_compact());
    for v in 0..2u8 {
        bytes[64] = v;
        if ecrecover(digest, &bytes).is_ok_and(|a| a == want) {
            return Ok(Signature {
                algorithm: AlgorithmId::Secp256k1Keccak,
                bytes: bytes.to_vec().into(),
            });
        }
    }
    Err(CryptoError::Mismatch)
}

#[derive(Deserialize)]
struct Envelope {
    version: u8,
    algorithm: u16,
    domain: String,
    digest: B256,
    fence: u64,
}

/// One key, one fence file, one lock.
pub struct Custody<B> {
    backend: B,
    fence_path: PathBuf,
    highest: Mutex<u64>,
}

impl<B: KeyBackend> Custody<B> {
    pub fn open(backend: B, state_dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        let dir: PathBuf = state_dir.into();
        fs::create_dir_all(&dir)?;
        let fence_path = dir.join(format!("fence-{}", hex::encode(backend.address())));
        let highest = match fs::read_to_string(&fence_path) {
            Ok(s) => s.trim().parse().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "fence file is not a number",
                )
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        Ok(Self {
            backend,
            fence_path,
            highest: Mutex::new(highest),
        })
    }

    /// Persist `n` (file, then directory) so a restart cannot lower the fence.
    fn persist(&self, n: u64) -> std::io::Result<()> {
        let tmp = self.fence_path.with_extension("tmp");
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(n.to_string().as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, &self.fence_path)?;
        match self.fence_path.parent() {
            Some(d) => File::open(d)?.sync_all(),
            None => Ok(()),
        }
    }

    /// Route one request; returns the HTTP status and JSON or text body.
    pub fn handle(&self, method: &str, path: &str, body: &[u8]) -> (u16, String) {
        match (method, path) {
            ("GET", HEALTH_PATH) => (200, "OK".into()),
            ("GET", PUBLIC_KEYS_PATH) => (
                200,
                format!(
                    r#"[{{"algorithm":1,"address":"{}"}}]"#,
                    self.backend.address()
                ),
            ),
            ("POST", "/v1/sign") => self.sign(body),
            _ => (404, err("not_found")),
        }
    }

    fn sign(&self, body: &[u8]) -> (u16, String) {
        let Ok(env) = serde_json::from_slice::<Envelope>(body) else {
            return (400, err("bad_envelope"));
        };
        if env.version != ENVELOPE_VERSION || env.algorithm != AlgorithmId::Secp256k1Keccak.id() {
            return (400, err("unsupported_version_or_algorithm"));
        }
        let Ok(domain) = domain_from_tag(&env.domain) else {
            return (400, err("unknown_domain"));
        };
        let mut highest = self.highest.lock().unwrap_or_else(|p| p.into_inner());
        if env.fence < *highest {
            return (
                409,
                format!(
                    r#"{{"error":"stale_fence","presented":{},"current":{}}}"#,
                    env.fence, *highest
                ),
            );
        }
        if env.fence > *highest {
            // Durable before the key is used: a crash after this cannot reopen the old fence.
            if self.persist(env.fence).is_err() {
                return (500, err("fence_not_persisted"));
            }
            *highest = env.fence;
        }
        let sig = self
            .backend
            .sign_rs(&env.digest)
            .and_then(|rs| finish_signature(&env.digest, &rs, self.backend.address()));
        match sig {
            Ok(s) => (
                200,
                format!(
                    r#"{{"version":{ENVELOPE_VERSION},"algorithm":1,"domain":"{}","digest":"{}","signature":"{}"}}"#,
                    domain.tag(),
                    env.digest,
                    hex::encode_prefixed(&s.bytes)
                ),
            ),
            Err(_) => (500, err("backend_failed")),
        }
    }
}

fn err(code: &str) -> String {
    format!(r#"{{"error":"{code}"}}"#)
}

/// Serve `custody` on `listener`, one thread per connection, until the listener fails.
pub fn serve<B: KeyBackend + 'static>(
    custody: std::sync::Arc<Custody<B>>,
    listener: TcpListener,
) -> std::io::Result<()> {
    for conn in listener.incoming() {
        let mut s = conn?;
        let c = custody.clone();
        std::thread::spawn(move || {
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            if let Some((m, p, body)) = read_request(&mut s) {
                let (status, out) = c.handle(&m, &p, &body);
                let _ = write!(
                    s,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                    out.len()
                );
            }
        });
    }
    Ok(())
}

const MAX_REQUEST: usize = 16 * 1024;

fn read_request(s: &mut impl Read) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_REQUEST {
            return None;
        }
        let Some(head) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let text = std::str::from_utf8(&buf[..head]).ok()?;
        let mut lines = text.lines();
        let mut first = lines.next()?.split(' ');
        let (m, p) = (first.next()?.to_string(), first.next()?.to_string());
        let len: usize = lines
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().ok())?
            })
            .unwrap_or(0);
        if head + 4 + len > MAX_REQUEST {
            return None;
        }
        if buf.len() >= head + 4 + len {
            return Some((m, p, buf[head + 4..head + 4 + len].to_vec()));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: a panic is the failure report
mod tests {
    use super::*;
    use crate::remote::{
        FencingToken, HttpRemoteSigner, RemoteSigner, SignRequest, DEFAULT_TIMEOUT,
    };
    use crate::LocalSigner;
    use std::sync::Arc;
    use xone_primitives::{Domain, Signer};

    /// Software key; with `flip` it returns the high-S twin to exercise normalisation.
    struct Soft(LocalSigner, bool);
    impl KeyBackend for Soft {
        fn address(&self) -> Address {
            self.0.address()
        }
        fn sign_rs(&self, d: &B256) -> Result<[u8; 64], CryptoError> {
            let s = self.0.sign(Domain::VoteV2, d)?;
            let mut rs = [0u8; 64];
            rs.copy_from_slice(&s.bytes[..64]);
            if self.1 {
                // s -> n - s
                let n =
                    hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
                        .unwrap();
                let mut borrow = 0i16;
                for i in (0..32).rev() {
                    let v = i16::from(n[i]) - i16::from(rs[32 + i]) - borrow;
                    rs[32 + i] = u8::try_from(v & 0xff).unwrap();
                    borrow = i16::from(v < 0);
                }
            }
            Ok(rs)
        }
    }

    #[test]
    fn high_s_is_normalised_and_v_found() {
        let key = LocalSigner::from_dev_seed("custody-vector").unwrap();
        let want = key.address();
        let d = B256::repeat_byte(7);
        let low = Soft(LocalSigner::from_dev_seed("custody-vector").unwrap(), false);
        let high = Soft(key, true);
        let a = finish_signature(&d, &low.sign_rs(&d).unwrap(), want).unwrap();
        let b = finish_signature(&d, &high.sign_rs(&d).unwrap(), want).unwrap();
        assert_eq!(
            a, b,
            "high-S twin must normalise to the same low-S signature"
        );
        assert!(finish_signature(&d, &low.sign_rs(&d).unwrap(), Address::ZERO).is_err());
    }

    #[test]
    fn envelope_round_trip_with_the_real_client_and_fence_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let key = LocalSigner::from_dev_seed("custody-rt").unwrap();
        let addr = key.address();
        let c = Arc::new(Custody::open(Soft(key, true), dir.path()).unwrap());
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1/sign", l.local_addr().unwrap());
        let c2 = c.clone();
        std::thread::spawn(move || serve(c2, l));
        let client = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, Some(addr)).unwrap();
        client.health().unwrap();
        assert_eq!(client.verify_holder().unwrap(), addr);
        let req = |fence| SignRequest {
            domain: Domain::VoteV2,
            digest: B256::repeat_byte(9),
            fence: FencingToken(fence),
        };
        // the client recovers the signature against `addr` itself
        client.sign(&req(5)).unwrap();
        client.sign(&req(5)).unwrap();
        client.sign(&req(6)).unwrap();
        assert!(client.sign(&req(5)).is_err(), "lower fence refused");
        // restart: the persisted fence still refuses 5
        let key = LocalSigner::from_dev_seed("custody-rt").unwrap();
        let c = Custody::open(Soft(key, false), dir.path()).unwrap();
        let body = format!(
            r#"{{"version":1,"algorithm":1,"domain":"{}","digest":"{}","fence":5}}"#,
            Domain::VoteV2.tag(),
            B256::ZERO
        );
        assert_eq!(c.handle("POST", "/v1/sign", body.as_bytes()).0, 409);
    }
}
