//! Google Cloud KMS key backend (`gcp-kms` feature): an `EC_SIGN_SECP256K1_SHA256` key version
//! that never leaves KMS.
//!
//! REST over HTTPS (no Google SDK): `GET .../publicKey` (PEM SPKI) at start and
//! `POST ...:asymmetricSign` with `{"digest":{"sha256":..}}` per request; the DER signature is
//! turned into `r || s` here, low-S and `v` are done by [`super::finish_signature`].
//!
//! Auth is an OAuth2 access token, so no RSA/JWT signing is needed: from
//! `GOOGLE_OAUTH_ACCESS_TOKEN`, from a 0600 token file (re-read on every call, so an external
//! refresher works), or from the GCE metadata server (cached, refreshed 60 s before expiry).
//! The token is never logged or printed.
// ponytail: no retry; the metadata server is plain http as on GCE, GCE_METADATA_HOST overrides.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_primitives::{Address, B256};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use xone_primitives::CryptoError;
use zeroize::Zeroizing;

use super::kms_common::{address_from_spki, parse_endpoint, round_trip, rs_from_der};
use super::KeyBackend;

const REFRESH_MARGIN: u64 = 60;

pub enum TokenSource {
    Env,
    File(PathBuf),
    /// GCE metadata server `host[:port]`.
    Metadata(String),
}

type Token = (Zeroizing<String>, u64);

pub struct Auth {
    source: TokenSource,
    cache: Mutex<Option<Token>>,
}

/// `access_token` and `expires_in` of a metadata-server token reply.
pub fn parse_metadata_token(body: &[u8]) -> Result<(String, u64), String> {
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "metadata token reply is not JSON")?;
    let tok = v["access_token"].as_str().filter(|t| !t.is_empty());
    let exp = v["expires_in"].as_u64();
    match (tok, exp) {
        (Some(t), Some(e)) => Ok((t.into(), e)),
        _ => Err("metadata token reply has no access_token and expires_in".into()),
    }
}

impl Auth {
    /// A token file when given, else `GOOGLE_OAUTH_ACCESS_TOKEN`, else the metadata server.
    #[allow(clippy::disallowed_methods)] // the custody service reads its token from the environment by design
    pub fn new(token_file: Option<PathBuf>) -> Self {
        let source = match token_file {
            Some(f) => TokenSource::File(f),
            None if std::env::var("GOOGLE_OAUTH_ACCESS_TOKEN").is_ok_and(|v| !v.is_empty()) => {
                TokenSource::Env
            }
            None => TokenSource::Metadata(
                std::env::var("GCE_METADATA_HOST")
                    .unwrap_or_else(|_| "metadata.google.internal".into()),
            ),
        };
        Self::with_source(source)
    }

    pub fn with_source(source: TokenSource) -> Self {
        Self {
            source,
            cache: Mutex::new(None),
        }
    }

    #[allow(clippy::disallowed_methods)] // see `new`
    fn bearer(&self) -> Result<Zeroizing<String>, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        match &self.source {
            TokenSource::Env => std::env::var("GOOGLE_OAUTH_ACCESS_TOKEN")
                .ok()
                .filter(|v| !v.is_empty())
                .map(Zeroizing::new)
                .ok_or_else(|| "GOOGLE_OAUTH_ACCESS_TOKEN is not set".into()),
            TokenSource::File(p) => {
                let d = crate::secure_file::read_secret_file(p, None, 8192)
                    .map_err(|e| format!("cannot read GCP token file: {e}"))?;
                let t = std::str::from_utf8(&d).map_err(|_| "GCP token file is not UTF-8")?;
                Ok(Zeroizing::new(t.trim().to_string()))
            }
            TokenSource::Metadata(host) => self.cached(now, || fetch_metadata(host)),
        }
    }

    /// The cached token while it has more than [`REFRESH_MARGIN`] seconds left, else `fetch`
    /// (token, lifetime in seconds). `now` is a parameter so tests can use a fake clock.
    fn cached(
        &self,
        now: u64,
        fetch: impl FnOnce() -> Result<(String, u64), String>,
    ) -> Result<Zeroizing<String>, String> {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((t, exp)) = c.as_ref() {
            if now + REFRESH_MARGIN < *exp {
                return Ok(t.clone());
            }
        }
        let (t, life) = fetch()?;
        let t = Zeroizing::new(t);
        *c = Some((t.clone(), now + life));
        Ok(t)
    }
}

fn fetch_metadata(host: &str) -> Result<(String, u64), String> {
    let (h, port) = match host.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().map_err(|_| "bad GCE_METADATA_HOST port")?),
        None => (host, 80),
    };
    let req = format!(
        "GET /computeMetadata/v1/instance/service-accounts/default/token HTTP/1.1\r\nHost: {host}\r\nMetadata-Flavor: Google\r\nConnection: close\r\n\r\n"
    );
    let buf = round_trip(false, h, port, req.as_bytes())?;
    let (status, body) = crate::remote::parse_http(&buf)
        .map_err(|_| "metadata server reply is not valid HTTP".to_string())?;
    if status != 200 {
        return Err(format!("metadata server token HTTP {status}"));
    }
    parse_metadata_token(&body)
}

/// Address of a PEM `PUBLIC KEY` block (what `publicKey` returns).
pub fn address_from_pem(pem: &str) -> Result<Address, String> {
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = B64
        .decode(b64.trim())
        .map_err(|_| "GCP public key is not PEM")?;
    address_from_spki(&der)
}

pub struct GcpKmsKey {
    auth: Auth,
    /// `projects/../cryptoKeyVersions/N`
    name: String,
    tls: bool,
    host: String,
    port: u16,
    address: Address,
}

impl GcpKmsKey {
    /// `endpoint` defaults to `https://cloudkms.googleapis.com`; `http://` only to loopback.
    pub fn open(auth: Auth, name: &str, endpoint: Option<&str>) -> Result<Self, String> {
        let ok = name.starts_with("projects/")
            && name.contains("/cryptoKeyVersions/")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b))
            && !name.contains("..");
        if !ok {
            return Err("GCP key version must be projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/N".into());
        }
        let url = endpoint.unwrap_or("https://cloudkms.googleapis.com");
        let (tls, host, port) = parse_endpoint(url, "GCP KMS")?;
        let mut k = Self {
            auth,
            name: name.into(),
            tls,
            host,
            port,
            address: Address::ZERO,
        };
        let rsp = k.call("GET", &format!("/v1/{name}/publicKey"), "")?;
        if rsp["algorithm"] != "EC_SIGN_SECP256K1_SHA256" {
            return Err("GCP key version is not EC_SIGN_SECP256K1_SHA256".into());
        }
        k.address = address_from_pem(rsp["pem"].as_str().ok_or("GCP reply has no pem")?)?;
        Ok(k)
    }

    fn call(&self, method: &str, path: &str, body: &str) -> Result<serde_json::Value, String> {
        let host = if self.port == if self.tls { 443 } else { 80 } {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let tok = self.auth.bearer()?;
        let req = Zeroizing::new(format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            tok.as_str(),
            body.len()
        ));
        let buf = round_trip(self.tls, &self.host, self.port, req.as_bytes())?;
        let (status, payload) = crate::remote::parse_http(&buf)
            .map_err(|_| "GCP KMS reply is not valid HTTP".to_string())?;
        if status != 200 {
            return Err(format!("GCP KMS {method} HTTP {status}"));
        }
        serde_json::from_slice(&payload).map_err(|_| "GCP KMS reply is not JSON".to_string())
    }
}

impl KeyBackend for GcpKmsKey {
    fn address(&self) -> Address {
        self.address
    }
    fn sign_rs(&self, digest: &B256) -> Result<[u8; 64], CryptoError> {
        let body = format!(r#"{{"digest":{{"sha256":"{}"}}}}"#, B64.encode(digest));
        self.call("POST", &format!("/v1/{}:asymmetricSign", self.name), &body)
            .and_then(|r| {
                let sig = r["signature"]
                    .as_str()
                    .ok_or("GCP reply has no signature")?;
                B64.decode(sig)
                    .map_err(|_| "GCP signature is not base64".to_string())
            })
            .and_then(|d| rs_from_der(&d))
            .map_err(|e| {
                tracing::warn!("{e}");
                CryptoError::Sign
            })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: a panic is the failure report
mod tests {
    use super::*;
    use crate::custody::Custody;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn hex_dec(s: &str) -> Vec<u8> {
        alloy_primitives::hex::decode(s).unwrap()
    }

    fn pem(pk: &secp256k1::PublicKey) -> String {
        let mut d = hex_dec("3056301006072a8648ce3d020106052b8104000a034200");
        d.extend(pk.serialize_uncompressed());
        let b = B64.encode(d);
        let lines: Vec<&str> = b
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            lines.join("\n")
        )
    }

    fn token_file(dir: &std::path::Path, body: &str) -> PathBuf {
        use std::os::unix::fs::OpenOptionsExt;
        let f = dir.join("tok");
        let _ = std::fs::remove_file(&f);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true).mode(0o600);
        o.open(&f).unwrap().write_all(body.as_bytes()).unwrap();
        f
    }

    #[test]
    fn pem_to_address() {
        let one = secp256k1::SecretKey::from_slice(&[&[0u8; 31][..], &[1]].concat()).unwrap();
        let pk = secp256k1::PublicKey::from_secret_key(&secp256k1::Secp256k1::new(), &one);
        assert_eq!(
            address_from_pem(&pem(&pk)).unwrap(),
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
                .parse::<Address>()
                .unwrap()
        );
        assert!(
            address_from_pem("-----BEGIN PUBLIC KEY-----\n!!\n-----END PUBLIC KEY-----").is_err()
        );
    }

    #[test]
    fn metadata_token_reply() {
        let (t, e) = parse_metadata_token(
            br#"{"access_token":"ya29.x","expires_in":3599,"token_type":"Bearer"}"#,
        )
        .unwrap();
        assert_eq!((t.as_str(), e), ("ya29.x", 3599));
        assert!(parse_metadata_token(br#"{"expires_in":5}"#).is_err());
        assert!(parse_metadata_token(b"nope").is_err());
    }

    #[test]
    fn token_refreshes_before_expiry() {
        let a = Auth::with_source(TokenSource::Env);
        let mut calls = 0;
        let mut get = |now: u64| {
            a.cached(now, || {
                calls += 1;
                Ok((format!("t{calls}"), 3600))
            })
            .unwrap()
        };
        assert_eq!(get(1000).as_str(), "t1"); // expires at 4600
        assert_eq!(get(4000).as_str(), "t1");
        assert_eq!(get(4539).as_str(), "t1"); // 61 s left
        assert_eq!(get(4540).as_str(), "t2"); // 60 s left: refresh
        assert_eq!(get(4541).as_str(), "t2");
        assert!(a.cached(99_999, || Err("down".into())).is_err());
    }

    #[test]
    fn token_file_is_reread() {
        let d = tempfile::tempdir().unwrap();
        let a = Auth::with_source(TokenSource::File(token_file(d.path(), "one\n")));
        assert_eq!(a.bearer().unwrap().as_str(), "one");
        token_file(d.path(), "two\n");
        assert_eq!(a.bearer().unwrap().as_str(), "two");
    }

    /// Fake Cloud KMS on loopback: publicKey, and asymmetricSign with a real key returning a
    /// deliberately high-S DER signature.
    fn fake_kms(sk: secp256k1::SecretKey, name: &'static str) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).unwrap();
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                assert!(text.contains("Authorization: Bearer test-token\r\n"));
                let out = if text.starts_with(&format!("GET /v1/{name}/publicKey ")) {
                    let pk =
                        secp256k1::PublicKey::from_secret_key(&secp256k1::Secp256k1::new(), &sk);
                    serde_json::json!({"pem": pem(&pk), "algorithm": "EC_SIGN_SECP256K1_SHA256"})
                        .to_string()
                } else {
                    assert!(text.starts_with(&format!("POST /v1/{name}:asymmetricSign ")));
                    let req: serde_json::Value =
                        serde_json::from_str(text.split("\r\n\r\n").nth(1).unwrap()).unwrap();
                    let m = secp256k1::Message::from_digest(
                        B64.decode(req["digest"]["sha256"].as_str().unwrap())
                            .unwrap()
                            .try_into()
                            .unwrap(),
                    );
                    let mut sig = secp256k1::Secp256k1::new().sign_ecdsa(&m, &sk);
                    sig.normalize_s();
                    let c = sig.serialize_compact();
                    // flip to high-S: s' = n - s
                    let n =
                        hex_dec("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
                    let mut hi = [0u8; 32];
                    let mut borrow = 0i16;
                    for i in (0..32).rev() {
                        let v = i16::from(n[i]) - i16::from(c[32 + i]) - borrow;
                        borrow = i16::from(v < 0);
                        hi[i] = u8::try_from(v.rem_euclid(256)).unwrap();
                    }
                    let int = |x: &[u8]| {
                        let mut v = vec![0x02, if x[0] & 0x80 != 0 { 33 } else { 32 }];
                        if x[0] & 0x80 != 0 {
                            v.push(0);
                        }
                        v.extend(x);
                        v
                    };
                    let mut body = int(&c[..32]);
                    body.extend(int(&hi));
                    let mut der = vec![0x30, u8::try_from(body.len()).unwrap()];
                    der.extend(body);
                    serde_json::json!({"signature": B64.encode(der)}).to_string()
                };
                write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                    out.len()
                )
                .unwrap();
            }
        });
        url
    }

    #[test]
    fn signs_through_custody_with_a_fake_cloud_kms() {
        let name = "projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1";
        let sk = secp256k1::SecretKey::from_slice(&[7u8; 32]).unwrap();
        let url = fake_kms(sk, name);
        let d = tempfile::tempdir().unwrap();
        let auth = Auth::with_source(TokenSource::File(token_file(d.path(), "test-token\n")));
        let key = GcpKmsKey::open(auth, name, Some(&url)).unwrap();
        let want = key.address();
        let c = Custody::open(key, d.path().join("state")).unwrap();
        let digest = B256::repeat_byte(0x42);
        let rs = c.backend.sign_rs(&digest).unwrap();
        let s = secp256k1::ecdsa::Signature::from_compact(&rs).unwrap();
        let mut n = s;
        n.normalize_s();
        assert_ne!(s, n, "fake KMS must return a high-S signature");
        let sig = crate::custody::finish_signature(&digest, &rs, want).unwrap();
        assert_eq!(
            xone_primitives::ecrecover(&digest, &sig.bytes).unwrap(),
            want
        );
        let body = format!(
            r#"{{"version":1,"algorithm":1,"domain":"{}","digest":"{digest}","fence":1}}"#,
            xone_primitives::Domain::VoteV2.tag()
        );
        let (status, out) = c.handle("POST", "/v1/sign", body.as_bytes());
        assert_eq!(status, 200, "{out}");
        assert!(GcpKmsKey::open(Auth::with_source(TokenSource::Env), "../x", Some(&url)).is_err());
    }
}
