//! AWS KMS key backend (`aws-kms` feature): an `ECC_SECG_P256K1` key that never leaves KMS.
//!
//! AWS JSON 1.1 over HTTPS, requests signed with SigV4 written here (no AWS SDK). `Sign` is
//! called with `MessageType=DIGEST`, `ECDSA_SHA_256`, so KMS signs our 32-byte digest as is and
//! returns a DER signature; low-S and `v` are done by [`super::finish_signature`].
//!
//! SigV4: <https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html>; checked
//! against the official `aws-sig-v4-test-suite` cases (get-vanilla, post-x-www-form-urlencoded).
//! Credentials come from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`
//! (optional) or a 0600 file of `NAME=value` lines; they are never logged or printed.
// ponytail: no retry, no IMDS/role credentials; add when a deployment needs them.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_primitives::{Address, B256};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use sha2::{Digest, Sha256};
use xone_primitives::CryptoError;
use zeroize::Zeroizing;

use super::KeyBackend;

pub struct Credentials {
    access_key: String,
    secret: Zeroizing<String>,
    token: Option<Zeroizing<String>>,
}

impl Credentials {
    #[allow(clippy::disallowed_methods)] // the custody service reads its credentials from the environment by design
    pub fn from_env() -> Result<Self, String> {
        let get = |n: &str| std::env::var(n).ok().filter(|v| !v.is_empty());
        Self::build(
            get("AWS_ACCESS_KEY_ID"),
            get("AWS_SECRET_ACCESS_KEY"),
            get("AWS_SESSION_TOKEN"),
        )
    }

    /// A 0600 file of `AWS_ACCESS_KEY_ID=..`, `AWS_SECRET_ACCESS_KEY=..` and optional
    /// `AWS_SESSION_TOKEN=..` lines.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let data = crate::secure_file::read_secret_file(path, None, 8192)
            .map_err(|e| format!("cannot read AWS credentials file: {e}"))?;
        let text = std::str::from_utf8(&data).map_err(|_| "AWS credentials file is not UTF-8")?;
        let find = |n: &str| {
            text.lines().find_map(|l| {
                let (k, v) = l.split_once('=')?;
                (k.trim() == n).then(|| v.trim().to_string())
            })
        };
        Self::build(
            find("AWS_ACCESS_KEY_ID"),
            find("AWS_SECRET_ACCESS_KEY"),
            find("AWS_SESSION_TOKEN"),
        )
    }

    fn build(ak: Option<String>, sk: Option<String>, tok: Option<String>) -> Result<Self, String> {
        match (ak, sk) {
            (Some(access_key), Some(sk)) => Ok(Self {
                access_key,
                secret: Zeroizing::new(sk),
                token: tok.map(Zeroizing::new),
            }),
            _ => Err("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are required".into()),
        }
    }
}

/// HMAC-SHA256 (RFC 2104).
fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(msg);
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn hex(b: &[u8]) -> String {
    alloy_primitives::hex::encode(b)
}

/// What one SigV4 request is made of. `headers` are `(lowercase name, trimmed value)` sorted
/// by name and include `host` and `x-amz-date`; `query` is already canonical.
pub struct Sigv4<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub payload: &'a [u8],
    pub amz_date: &'a str,
    pub region: &'a str,
    pub service: &'a str,
}

/// The SigV4 `Authorization` header value.
pub fn sigv4_authorization(creds: &Credentials, r: &Sigv4) -> String {
    let canon_headers: String = r
        .headers
        .iter()
        .map(|(n, v)| format!("{n}:{v}\n"))
        .collect();
    let signed = r.headers.iter().map(|h| h.0).collect::<Vec<_>>().join(";");
    let canonical = format!(
        "{}\n{}\n{}\n{canon_headers}\n{signed}\n{}",
        r.method,
        r.path,
        r.query,
        hex(&Sha256::digest(r.payload))
    );
    let day = &r.amz_date[..8];
    let scope = format!("{day}/{}/{}/aws4_request", r.region, r.service);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        r.amz_date,
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let k = hmac(format!("AWS4{}", &*creds.secret).as_bytes(), day.as_bytes());
    let k = hmac(&k, r.region.as_bytes());
    let k = hmac(&k, r.service.as_bytes());
    let k = hmac(&k, b"aws4_request");
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={}",
        creds.access_key,
        hex(&hmac(&k, to_sign.as_bytes()))
    )
}

/// `YYYYMMDDTHHMMSSZ` for a Unix time (civil-from-days, H. Hinnant).
fn amz_date(secs: u64) -> String {
    let (days, rem) = (i64::try_from(secs / 86400).unwrap_or(0), secs % 86400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub use super::kms_common::{address_from_spki, rs_from_der};

pub struct AwsKmsKey {
    creds: Credentials,
    region: String,
    key_id: String,
    tls: bool,
    host: String,
    port: u16,
    address: Address,
}

impl AwsKmsKey {
    /// `endpoint` defaults to `https://kms.<region>.amazonaws.com`; `http://` only to loopback.
    pub fn open(
        creds: Credentials,
        region: &str,
        key_id: &str,
        endpoint: Option<&str>,
    ) -> Result<Self, String> {
        let url = endpoint
            .map(str::to_string)
            .unwrap_or_else(|| format!("https://kms.{region}.amazonaws.com"));
        let (tls, host, port) = super::kms_common::parse_endpoint(&url, "AWS KMS")?;
        let mut k = Self {
            creds,
            region: region.into(),
            key_id: key_id.into(),
            tls,
            host,
            port,
            address: Address::ZERO,
        };
        let rsp = k.call(
            "GetPublicKey",
            &format!(r#"{{"KeyId":{}}}"#, json_str(key_id)),
        )?;
        k.address = address_from_spki(&field_b64(&rsp, "PublicKey")?)?;
        Ok(k)
    }

    fn call(&self, op: &str, body: &str) -> Result<serde_json::Value, String> {
        let host = if self.port == if self.tls { 443 } else { 80 } {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        let date = amz_date(secs);
        let ctype = "application/x-amz-json-1.1";
        let target = format!("TrentService.{op}");
        let tok = self.creds.token.as_ref().map(|t| t.as_str());
        let mut h = vec![
            ("content-type", ctype),
            ("host", host.as_str()),
            ("x-amz-date", date.as_str()),
        ];
        if let Some(t) = tok {
            h.push(("x-amz-security-token", t));
        }
        h.push(("x-amz-target", target.as_str()));
        let auth = sigv4_authorization(
            &self.creds,
            &Sigv4 {
                method: "POST",
                path: "/",
                query: "",
                headers: &h,
                payload: body.as_bytes(),
                amz_date: &date,
                region: &self.region,
                service: "kms",
            },
        );
        let mut req = format!(
            "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: {ctype}\r\nX-Amz-Date: {date}\r\nX-Amz-Target: {target}\r\n"
        );
        if let Some(t) = tok {
            req.push_str(&format!("X-Amz-Security-Token: {t}\r\n"));
        }
        req.push_str(&format!(
            "Authorization: {auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        let buf = super::kms_common::round_trip(self.tls, &self.host, self.port, req.as_bytes())?;
        let (status, payload) = crate::remote::parse_http(&buf)
            .map_err(|_| "AWS KMS reply is not valid HTTP".to_string())?;
        let json: serde_json::Value =
            serde_json::from_slice(&payload).map_err(|_| format!("AWS KMS HTTP {status}"))?;
        if status != 200 {
            let t = json.get("__type").and_then(|v| v.as_str()).unwrap_or("");
            return Err(format!("AWS KMS {op} HTTP {status} {t}"));
        }
        Ok(json)
    }
}

fn json_str(s: &str) -> String {
    serde_json::Value::String(s.into()).to_string()
}

fn field_b64(v: &serde_json::Value, name: &str) -> Result<Vec<u8>, String> {
    v.get(name)
        .and_then(|x| x.as_str())
        .and_then(|s| B64.decode(s).ok())
        .ok_or_else(|| format!("AWS KMS reply has no valid {name}"))
}

impl KeyBackend for AwsKmsKey {
    fn address(&self) -> Address {
        self.address
    }
    fn sign_rs(&self, digest: &B256) -> Result<[u8; 64], CryptoError> {
        let body = format!(
            r#"{{"KeyId":{},"Message":"{}","MessageType":"DIGEST","SigningAlgorithm":"ECDSA_SHA_256"}}"#,
            json_str(&self.key_id),
            B64.encode(digest)
        );
        self.call("Sign", &body)
            .and_then(|r| field_b64(&r, "Signature"))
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

    fn creds() -> Credentials {
        Credentials::build(
            Some("AKIDEXAMPLE".into()),
            Some("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into()),
            None,
        )
        .unwrap()
    }

    fn vector(method: &str, headers: &[(&str, &str)], payload: &[u8]) -> String {
        sigv4_authorization(
            &creds(),
            &Sigv4 {
                method,
                path: "/",
                query: "",
                headers,
                payload,
                amz_date: "20150830T123600Z",
                region: "us-east-1",
                service: "service",
            },
        )
    }

    // aws-sig-v4-test-suite: get-vanilla and post-x-www-form-urlencoded
    #[test]
    fn sigv4_matches_the_aws_test_suite() {
        assert_eq!(
            vector(
                "GET",
                &[("host", "example.amazonaws.com"), ("x-amz-date", "20150830T123600Z")],
                b""
            ),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        assert_eq!(
            vector(
                "POST",
                &[
                    ("content-type", "application/x-www-form-urlencoded"),
                    ("host", "example.amazonaws.com"),
                    ("x-amz-date", "20150830T123600Z")
                ],
                b"Param1=value1"
            ),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"
        );
    }

    #[test]
    fn date_format() {
        assert_eq!(amz_date(1_440_938_160), "20150830T123600Z");
        assert_eq!(amz_date(951_782_400), "20000229T000000Z");
    }

    // secp256k1 key 1 (generator point)
    const G_X: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const G_Y: &str = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

    fn spki() -> Vec<u8> {
        let mut d = hex_dec("3056301006072a8648ce3d020106052b8104000a034200");
        d.push(4);
        d.extend(hex_dec(G_X));
        d.extend(hex_dec(G_Y));
        d
    }

    fn hex_dec(s: &str) -> Vec<u8> {
        alloy_primitives::hex::decode(s).unwrap()
    }

    #[test]
    fn spki_and_der_parsing() {
        // address of private key 1
        assert_eq!(
            address_from_spki(&spki()).unwrap(),
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
                .parse::<Address>()
                .unwrap()
        );
        let mut wrong = spki();
        wrong[10] ^= 1;
        assert!(address_from_spki(&wrong).is_err());
        // r with a leading 0x00 pad (high bit set), s short (31 bytes)
        let s = "01".repeat(31);
        let der = hex_dec(&format!("3044022100{}021f{s}", "ff".repeat(32)));
        let rs = rs_from_der(&der).unwrap();
        assert_eq!(&rs[..32], &[0xff; 32]);
        let mut want_s = [1u8; 32];
        want_s[0] = 0;
        assert_eq!(&rs[32..], &want_s);
        assert!(rs_from_der(&der[..der.len() - 1]).is_err());
        assert!(rs_from_der(&[0x30, 0x00]).is_err());
    }

    /// Fake KMS on loopback: answers GetPublicKey and signs with a real key, returning a DER
    /// signature that is deliberately high-S.
    fn fake_kms(sk: secp256k1::SecretKey) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).unwrap();
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                assert!(text.contains("Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"));
                assert!(text.contains("/us-east-1/kms/aws4_request"));
                let body = text.split("\r\n\r\n").nth(1).unwrap();
                let req: serde_json::Value = serde_json::from_str(body).unwrap();
                let out = if text.contains("TrentService.GetPublicKey") {
                    let pk =
                        secp256k1::PublicKey::from_secret_key(&secp256k1::Secp256k1::new(), &sk);
                    let mut d = hex_dec("3056301006072a8648ce3d020106052b8104000a034200");
                    d.extend(pk.serialize_uncompressed());
                    format!(r#"{{"PublicKey":"{}"}}"#, B64.encode(d))
                } else {
                    assert!(text.contains("TrentService.Sign"));
                    assert_eq!(req["MessageType"], "DIGEST");
                    assert_eq!(req["SigningAlgorithm"], "ECDSA_SHA_256");
                    let m = secp256k1::Message::from_digest(
                        B64.decode(req["Message"].as_str().unwrap())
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
                        let mut v = vec![0x02, 0, 0];
                        v.truncate(2);
                        if x[0] & 0x80 != 0 {
                            v[1] = 33;
                            v.push(0);
                        } else {
                            v[1] = 32;
                        }
                        v.extend(x);
                        v
                    };
                    let mut body = int(&c[..32]);
                    body.extend(int(&hi));
                    let mut der = vec![0x30, u8::try_from(body.len()).unwrap()];
                    der.extend(body);
                    format!(r#"{{"Signature":"{}"}}"#, B64.encode(der))
                };
                write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-amz-json-1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                    out.len()
                )
                .unwrap();
            }
        });
        url
    }

    #[test]
    fn signs_through_custody_with_a_fake_kms() {
        let sk = secp256k1::SecretKey::from_slice(&[7u8; 32]).unwrap();
        let url = fake_kms(sk);
        let key = AwsKmsKey::open(creds(), "us-east-1", "alias/test", Some(&url)).unwrap();
        let want = key.address();
        let dir = tempfile::tempdir().unwrap();
        let c = Custody::open(key, dir.path()).unwrap();
        let digest = B256::repeat_byte(0x42);
        // the backend's s is high; Custody must normalise it and recover the same address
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
    }
}
