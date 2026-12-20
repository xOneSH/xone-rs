//! Remote-signer client interface, an in-process test double, and the HTTP transport.
//!
//! Only the safety unit may call a [`RemoteSigner`]. The fencing token is a monotonically
//! increasing `u64` that the signer ratchets: it refuses any token below the highest it has
//! seen. ADR-010 section 8 decided on a quiet window instead of a token and says a lease
//! "is another gate in front of `Fence::open`"; key custody asks for a token on the wire.
//!
//! The network transport posts a versioned XDC signing envelope (`algorithm`, `domain`,
//! `digest`, `fence`) to an `http://` or `https://` URL. Non-loopback hosts require
//! HTTPS unless `--signer.allow-http` is set. That flag is a development override and is
//! refused on public mainnets by the node. A request is retried only for a connect
//! failure or HTTP 429/503; a timeout or drop after the request has been written is an
//! ambiguous outcome and is not retried.
//!
//! The same envelope takes ML-DSA-65 (algorithm 2) for the hybrid V2 domains of a pq-devnet
//! chain ([`PqSignRequest`]): it then also carries `message`, the hybrid `M'` whose keccak256 is
//! `digest`, because ML-DSA signs `M'` itself. Both ends check that `M'` is of the request's
//! domain ([`pq_digest`]), and the signer ratchets the same fence for both algorithms.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
pub use xone_tls::Policy;

use alloy_primitives::{hex, keccak256, Address, Bytes, B256};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use xone_primitives::{AlgorithmId, CryptoError, Domain, Secp256k1Verifier, Signature, Verifier};
use zeroize::Zeroizing;

use crate::token::BearerToken;

/// Wire version of the XDC remote-signing envelope.
pub const ENVELOPE_VERSION: u8 = 1;

/// Default request deadline.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(2000);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FencingToken(pub u64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignRequest {
    pub domain: Domain,
    pub digest: B256,
    pub fence: FencingToken,
}

/// ML-DSA-65 (FIPS 204), the PQ algorithm id an envelope may carry.
pub const ML_DSA_65: u16 = 0x0002;
/// Bytes of an ML-DSA-65 signature (FIPS 204 Table 2).
pub const ML_DSA_65_SIG: usize = 3_309;
/// Bytes of an encoded ML-DSA-65 public key (FIPS 204 Table 2).
pub const ML_DSA_65_PK: usize = 1_952;
/// The domains an ML-DSA-65 request may name: the hybrid vote, timeout and seal.
pub const PQ_DOMAINS: [Domain; 3] = [Domain::VoteV2, Domain::TimeoutV2, Domain::SealV2];
/// Largest `M'` an ML-DSA-65 request carries. A V2 vote, timeout or seal `M'` is under 300 bytes.
pub const MAX_PQ_MESSAGE: usize = 1024;

/// The ML-DSA-65 half of a hybrid V2 signature: `message` is the hybrid `M'` of `domain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqSignRequest {
    pub domain: Domain,
    pub message: Bytes,
    pub fence: FencingToken,
}

/// The digest an ML-DSA-65 request carries for `message`, after the checks both ends make: the
/// domain is one of [`PQ_DOMAINS`], `message` is at most [`MAX_PQ_MESSAGE`] bytes and is an `M'`
/// of that domain for the pair (secp256k1, ML-DSA-65). A request of one domain can never carry
/// the bytes of another.
pub fn pq_digest(domain: Domain, message: &[u8]) -> Result<B256, String> {
    if !PQ_DOMAINS.contains(&domain) {
        return Err(format!(
            "domain {} takes no ML-DSA-65 signature",
            domain.tag()
        ));
    }
    if message.len() > MAX_PQ_MESSAGE {
        return Err(format!(
            "message of {} bytes is larger than {MAX_PQ_MESSAGE}",
            message.len()
        ));
    }
    let prefix =
        xone_primitives::hybrid_message(domain, AlgorithmId::Secp256k1Keccak.id(), ML_DSA_65, &[]);
    if message.len() <= prefix.len() || !message.starts_with(&prefix) {
        return Err(format!(
            "message is not a hybrid message of {} for secp256k1 and ML-DSA-65",
            domain.tag()
        ));
    }
    Ok(keccak256(message))
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Refusal {
    #[error("stale fencing token {presented:?}; the signer has seen {current:?}")]
    StaleFence {
        presented: FencingToken,
        current: FencingToken,
    },
    #[error("signing failed: {0}")]
    Backend(#[from] CryptoError),
    #[error("remote signer timed out")]
    Timeout,
    #[error("remote signer outcome is uncertain ({0}); the request was not retried")]
    Ambiguous(&'static str),
    #[error("remote signer is unreachable after {attempts} attempt(s): {last}")]
    Transient { attempts: u32, last: String },
    #[error("remote signer protocol error: {0}")]
    Protocol(String),
    #[error("remote signer HTTP {0}")]
    Http(u16),
}

pub trait RemoteSigner {
    fn sign(&self, req: &SignRequest) -> Result<Signature, Refusal>;
    /// Reachability check that never requests a signature (Teku `/upcheck`).
    fn health(&self) -> Result<(), Refusal> {
        Ok(())
    }

    /// Public keys the remote will sign for, as XDC addresses. Default: none.
    fn accounts(&self) -> Result<Vec<Address>, Refusal> {
        Ok(Vec::new())
    }

    /// The ML-DSA-65 half of a hybrid V2 signature over `req.message`, from the same holder and
    /// fence as [`Self::sign`]. Default: refused (a classical-only signer).
    fn sign_pq(&self, _req: &PqSignRequest) -> Result<Bytes, Refusal> {
        Err(Refusal::Protocol(
            "this remote signer has no ML-DSA-65 path".into(),
        ))
    }

    /// The ML-DSA-65 public keys the remote signs with, one per domain of [`PQ_DOMAINS`] it
    /// serves. Default: none.
    fn pq_public_keys(&self) -> Result<Vec<(Domain, Bytes)>, Refusal> {
        Ok(Vec::new())
    }
}

/// Path of the non-signing health probe on the same host as `--signer.remote`.
pub const HEALTH_PATH: &str = "/upcheck";

/// Path of the public-key discovery list on the same host as `--signer.remote`.
pub const PUBLIC_KEYS_PATH: &str = "/v1/publicKeys";

/// Path of the ML-DSA-65 role-key list on the same host as `--signer.remote`. A signer
/// without one answers 404, which means no PQ keys.
pub const PQ_PUBLIC_KEYS_PATH: &str = "/v1/pqPublicKeys";

/// Maximum number of keys accepted from a discovery response.
pub const MAX_PUBLIC_KEYS: usize = 256;

/// TLS and plaintext policy for [`HttpRemoteSigner`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsOptions {
    /// PEM of CA certificates trusted for an `https://` signer.
    ///
    /// When set, only these certificates are trust roots. When unset, the
    /// public webpki roots are used.
    pub ca_path: Option<PathBuf>,
    /// Client certificate PEM (mutual TLS). Requires [`Self::key_path`].
    pub cert_path: Option<PathBuf>,
    /// Client key PEM for [`Self::cert_path`].
    pub key_path: Option<PathBuf>,
    /// File whose first line is the key password. The password is never stored on this struct.
    pub key_password_path: Option<PathBuf>,
    /// Development-only: allow `http://` to a non-loopback host.
    /// The node refuses this flag on public mainnets.
    pub allow_http: bool,
    /// File (mode 0600) whose first line is a bearer token sent as `Authorization: Bearer` on
    /// every request. The token is never a flag, a config value, or a log line.
    pub token_path: Option<PathBuf>,
    /// TLS versions and key exchange groups the client offers (`--signer.tls.policy`).
    /// The default keeps TLS 1.2 and the classical groups, so a signer without the hybrid
    /// group still connects; `PqOnly` refuses it at the handshake.
    pub policy: Policy,
}

impl TlsOptions {
    fn has_material(&self) -> bool {
        self.ca_path.is_some()
            || self.cert_path.is_some()
            || self.key_path.is_some()
            || self.key_password_path.is_some()
    }
}

pub(crate) fn is_loopback(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn url_host(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

pub(crate) fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let data = std::fs::read(path).map_err(|e| format!("cannot read TLS certificate file: {e}"))?;
    CertificateDer::pem_slice_iter(&data)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("cannot parse TLS certificate file: {e}"))
        .and_then(|c| {
            if c.is_empty() {
                Err("TLS certificate file contains no certificates".into())
            } else {
                Ok(c)
            }
        })
}

/// The client key is read through `read_secret_file`: a file wider than 0600 is refused, as the
/// keystore and node key are. Encrypted keys are not opened by this build, so the
/// password file is never read.
pub(crate) fn load_key(
    path: &Path,
    password_path: Option<&Path>,
) -> Result<PrivateKeyDer<'static>, String> {
    const MAX_KEY_BYTES: u64 = 1 << 20;
    let data = crate::secure_file::read_secret_file(path, MAX_KEY_BYTES)
        .map_err(|e| format!("cannot read TLS key file: {e}"))?;
    if data.windows(9).any(|w| w == b"ENCRYPTED") {
        return Err(
            "encrypted TLS client keys are not opened by this build (--signer.tls-key-password is not used); use an unencrypted PEM with file mode 0600"
                .into(),
        );
    }
    if password_path.is_some() {
        tracing::warn!("--signer.tls-key-password is ignored: the TLS client key is not encrypted");
    }
    PrivateKeyDer::from_pem_slice(&data).map_err(|e| format!("cannot parse TLS key file: {e}"))
}

/// Trust roots for a remote-signer TLS client: the CA file alone when it is set, otherwise
/// the public webpki roots.
fn trust_roots(opts: &TlsOptions) -> Result<RootCertStore, String> {
    if let Some(ca) = &opts.ca_path {
        let mut roots = RootCertStore::empty();
        for c in load_certs(ca)? {
            roots
                .add(c)
                .map_err(|e| format!("cannot trust TLS CA: {e}"))?;
        }
        return Ok(roots);
    }
    Ok(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    })
}

pub(crate) fn client_config(opts: &TlsOptions) -> Result<Arc<ClientConfig>, String> {
    let roots = trust_roots(opts)?;
    let builder = xone_tls::client_builder(opts.policy)
        .map_err(|e| format!("unsupported TLS versions: {e}"))?
        .with_root_certificates(roots);
    let cfg = match (&opts.cert_path, &opts.key_path) {
        (None, None) => builder.with_no_client_auth(),
        (Some(cert), Some(key)) => {
            let certs = load_certs(cert)?;
            let key = load_key(key, opts.key_password_path.as_deref())?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| format!("client certificate is not usable: {e}"))?
        }
        (Some(_), None) => return Err("--signer.tls-key is required with --signer.tls-cert".into()),
        (None, Some(_)) => return Err("--signer.tls-cert is required with --signer.tls-key".into()),
    };
    // At start-up, not at the first session: a signer that never completes a handshake still warns.
    // Once per process for this kind, however many remote-signer clients are built.
    warn_stand_alone_once!("remote signer", opts.policy);
    Ok(Arc::new(cfg))
}

pub(crate) fn domain_from_tag(tag: &str) -> Result<Domain, Refusal> {
    Domain::ALL
        .iter()
        .copied()
        .find(|d| d.tag() == tag)
        .ok_or_else(|| Refusal::Protocol(format!("unknown domain {tag}")))
}

#[derive(Debug, Serialize, Deserialize)]
struct Envelope {
    version: u8,
    algorithm: u16,
    domain: String,
    digest: B256,
    fence: u64,
    /// ML-DSA-65 only: the hybrid `M'` whose keccak256 is `digest`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message: Option<Bytes>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SignResponse {
    version: u8,
    algorithm: u16,
    domain: String,
    digest: B256,
    signature: Bytes,
}

#[derive(Debug, Deserialize)]
struct ErrorBody {
    error: String,
    presented: Option<u64>,
    current: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    tls: bool,
    host: String,
    port: u16,
    path: String,
    /// `unix:/abs/path`: connect to this Unix socket instead of `host:port`.
    unix: Option<PathBuf>,
}

/// HTTP or HTTPS client for a remote signer.
#[derive(Debug, Clone)]
pub struct HttpRemoteSigner {
    /// Redacted URL for logs and errors (no userinfo).
    display: String,
    target: Target,
    timeout: Duration,
    retries: u32,
    algorithm: AlgorithmId,
    expected: Option<Address>,
    /// Unix milliseconds of the last successful `/upcheck`. Zero if never.
    last_ok_ms: Arc<AtomicU64>,
    tls: Option<Arc<ClientConfig>>,
    token: Option<BearerToken>,
}

impl HttpRemoteSigner {
    /// `url` is `http://` on loopback, `https://`, or `unix:/abs/path` (a local socket). See [`Self::with_tls`] for CA and client identity.
    pub fn new(
        url: &str,
        timeout: Duration,
        retries: u32,
        expected: Option<Address>,
    ) -> Result<Self, String> {
        Self::with_tls(url, timeout, retries, expected, &TlsOptions::default())
    }

    /// Same as [`Self::new`], with operator CA, optional client certificates, and the plaintext override.
    pub fn with_tls(
        url: &str,
        timeout: Duration,
        retries: u32,
        expected: Option<Address>,
        tls: &TlsOptions,
    ) -> Result<Self, String> {
        let target = parse_signer_url(url, tls.allow_http)?;
        if !target.tls && tls.has_material() {
            return Err("TLS certificate options require an https:// remote signer URL".into());
        }
        let display = match &target.unix {
            Some(p) => format!("unix:{}", p.display()),
            None => format!(
                "{}://{}:{}{}",
                if target.tls { "https" } else { "http" },
                url_host(&target.host),
                target.port,
                target.path
            ),
        };
        let token = tls
            .token_path
            .as_deref()
            .map(BearerToken::from_file)
            .transpose()?;
        let tls = if target.tls {
            Some(client_config(tls)?)
        } else {
            None
        };
        Ok(Self {
            display,
            target,
            timeout,
            retries,
            algorithm: AlgorithmId::Secp256k1Keccak,
            expected,
            last_ok_ms: Arc::new(AtomicU64::new(0)),
            tls,
            token,
        })
    }

    pub fn url(&self) -> &str {
        &self.display
    }

    /// Instant of the last successful health check, if any.
    pub fn last_ok_ms(&self) -> Option<u64> {
        let n = self.last_ok_ms.load(Ordering::SeqCst);
        (n != 0).then_some(n)
    }
}

fn parse_signer_url(url: &str, allow_http: bool) -> Result<Target, String> {
    if let Some(p) = url.strip_prefix("unix:") {
        let p = Path::new(p);
        if !p.is_absolute() {
            return Err(
                "unix: remote signer needs an absolute socket path, unix:/run/xone/custody.sock"
                    .into(),
            );
        }
        return Ok(Target {
            tls: false,
            host: "localhost".into(),
            port: 80,
            path: "/v1/sign".into(),
            unix: Some(p.to_path_buf()),
        });
    }
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(
            "remote signer URL must be http:// or https:// host[:port][/path], or unix:/abs/path"
                .into(),
        );
    };
    if rest.contains('@') {
        return Err(
            "credentials in the signer URL are not accepted; use TLS client certificates".into(),
        );
    }
    let (hostport, path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, "/v1/sign".to_string()),
    };
    if hostport.is_empty() {
        return Err("remote signer URL has no host".into());
    }
    let path = if path == "/" {
        "/v1/sign".to_string()
    } else {
        path
    };
    let default_port = if tls { 443 } else { 80 };
    let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
        let (h, rest) = h
            .split_once(']')
            .ok_or_else(|| "remote signer URL has a bad IPv6 host".to_string())?;
        let port = match rest.strip_prefix(':') {
            Some(p) => parse_port(p)?,
            None if rest.is_empty() => default_port,
            _ => return Err("remote signer URL has a bad IPv6 host".into()),
        };
        (h.to_string(), port)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        (h.to_string(), parse_port(p)?)
    } else {
        (hostport.to_string(), default_port)
    };
    if host.is_empty() {
        return Err("remote signer URL has no host".into());
    }
    if !tls && !is_loopback(&host) && !allow_http {
        return Err(
            "plaintext HTTP to a non-loopback remote signer is refused; use https:// or --signer.allow-http for a private development network"
                .into(),
        );
    }
    Ok(Target {
        tls,
        host,
        port,
        path,
        unix: None,
    })
}

fn parse_port(p: &str) -> Result<u16, String> {
    p.parse()
        .map_err(|_| format!("remote signer URL has a bad port {p}"))
}

impl RemoteSigner for HttpRemoteSigner {
    fn sign(&self, req: &SignRequest) -> Result<Signature, Refusal> {
        let body = serde_json::to_vec(&Envelope {
            version: ENVELOPE_VERSION,
            algorithm: self.algorithm.id(),
            domain: req.domain.tag().to_string(),
            digest: req.digest,
            fence: req.fence.0,
            message: None,
        })
        .map_err(|e| Refusal::Protocol(e.to_string()))?;
        self.post(&body, |status, payload| {
            interpret(status, payload, req, self.algorithm, self.expected)
        })
    }

    fn sign_pq(&self, req: &PqSignRequest) -> Result<Bytes, Refusal> {
        let digest = pq_digest(req.domain, &req.message).map_err(Refusal::Protocol)?;
        let body = serde_json::to_vec(&Envelope {
            version: ENVELOPE_VERSION,
            algorithm: ML_DSA_65,
            domain: req.domain.tag().to_string(),
            digest,
            fence: req.fence.0,
            message: Some(req.message.clone()),
        })
        .map_err(|e| Refusal::Protocol(e.to_string()))?;
        self.post(&body, |status, payload| {
            let rsp = response(status, payload, req.fence, ML_DSA_65, req.domain, &digest)?;
            if rsp.signature.len() != ML_DSA_65_SIG {
                return Err(Refusal::Protocol(format!(
                    "ML-DSA-65 signature is {} bytes, not {ML_DSA_65_SIG}",
                    rsp.signature.len()
                )));
            }
            Ok(rsp.signature)
        })
    }

    fn pq_public_keys(&self) -> Result<Vec<(Domain, Bytes)>, Refusal> {
        match self.get(PQ_PUBLIC_KEYS_PATH) {
            Ok(payload) => parse_pq_public_keys(&payload),
            Err(Refusal::Http(404)) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    fn health(&self) -> Result<(), Refusal> {
        let target = Target {
            path: HEALTH_PATH.to_string(),
            ..self.target.clone()
        };
        let attempts = self.retries.saturating_add(1);
        let mut last = String::new();
        for i in 1..=attempts {
            match http(
                &target,
                "GET",
                b"",
                self.timeout,
                self.tls.as_ref(),
                self.token.as_ref(),
            ) {
                Ok((200, _)) => {
                    let ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                        .unwrap_or(1)
                        .max(1);
                    self.last_ok_ms.store(ms, Ordering::SeqCst);
                    return Ok(());
                }
                Ok((status, _)) => return Err(Refusal::Http(status)),
                Err(PostError::Transient(msg)) => {
                    last = msg;
                    if i < attempts {
                        std::thread::sleep(retry_wait(i, self.timeout));
                        continue;
                    }
                }
                Err(PostError::Timeout) => return Err(Refusal::Timeout),
                Err(PostError::Ambiguous(why)) => return Err(Refusal::Ambiguous(why)),
                Err(PostError::Protocol(e)) => return Err(Refusal::Protocol(e)),
            }
        }
        Err(Refusal::Transient { attempts, last })
    }

    fn accounts(&self) -> Result<Vec<Address>, Refusal> {
        parse_public_keys(&self.get(PUBLIC_KEYS_PATH)?)
    }
}

impl HttpRemoteSigner {
    /// A GET of `path` on the signer host: the 200 body, or the refusal. Retried as `/upcheck` is.
    fn get(&self, path: &str) -> Result<Vec<u8>, Refusal> {
        let target = Target {
            path: path.to_string(),
            ..self.target.clone()
        };
        let attempts = self.retries.saturating_add(1);
        let mut last = String::new();
        for i in 1..=attempts {
            match http(
                &target,
                "GET",
                b"",
                self.timeout,
                self.tls.as_ref(),
                self.token.as_ref(),
            ) {
                Ok((200, payload)) => return Ok(payload),
                Ok((status, _)) => return Err(Refusal::Http(status)),
                Err(PostError::Transient(msg)) => {
                    last = msg;
                    if i < attempts {
                        std::thread::sleep(retry_wait(i, self.timeout));
                        continue;
                    }
                }
                Err(PostError::Timeout) => return Err(Refusal::Timeout),
                Err(PostError::Ambiguous(why)) => return Err(Refusal::Ambiguous(why)),
                Err(PostError::Protocol(e)) => return Err(Refusal::Protocol(e)),
            }
        }
        Err(Refusal::Transient { attempts, last })
    }

    /// POSTs a signing envelope; `interpret` reads a final answer. A connect failure and HTTP
    /// 429/503 are retried, nothing after the request was written is.
    fn post<T>(
        &self,
        body: &[u8],
        interpret: impl Fn(u16, &[u8]) -> Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        let attempts = self.retries.saturating_add(1);
        let mut last = String::new();
        for i in 1..=attempts {
            match http_reply(
                &self.target,
                "POST",
                body,
                self.timeout,
                self.tls.as_ref(),
                self.token.as_ref(),
            ) {
                Ok((status, _payload, after)) if status == 429 || status == 503 => {
                    last = format!("HTTP {status}");
                    if i < attempts {
                        std::thread::sleep(retry_wait_after(i, after, self.timeout));
                        continue;
                    }
                }
                Ok((status, payload, _)) => return interpret(status, &payload),
                Err(PostError::Transient(msg)) => {
                    last = msg;
                    if i < attempts {
                        std::thread::sleep(retry_wait(i, self.timeout));
                        continue;
                    }
                }
                Err(PostError::Timeout) => return Err(Refusal::Timeout),
                Err(PostError::Ambiguous(why)) => return Err(Refusal::Ambiguous(why)),
                Err(PostError::Protocol(e)) => return Err(Refusal::Protocol(e)),
            }
        }
        Err(Refusal::Transient { attempts, last })
    }
}

impl HttpRemoteSigner {
    /// Confirm that `--signer.address` appears exactly once in the remote's key list.
    pub fn verify_holder(&self) -> Result<Address, Refusal> {
        let expected = self
            .expected
            .ok_or_else(|| Refusal::Protocol("remote signer address is not configured".into()))?;
        verify_holder(&self.accounts()?, expected)?;
        Ok(expected)
    }
}

fn verify_holder(keys: &[Address], expected: Address) -> Result<(), Refusal> {
    let n = keys.iter().filter(|a| **a == expected).count();
    match n {
        1 => Ok(()),
        0 => Err(Refusal::Protocol(format!(
            "remote signer does not hold {expected}"
        ))),
        _ => Err(Refusal::Protocol(format!(
            "remote signer lists {expected} {n} times"
        ))),
    }
}

fn parse_public_keys(payload: &[u8]) -> Result<Vec<Address>, Refusal> {
    let v: serde_json::Value = serde_json::from_slice(payload)
        .map_err(|e| Refusal::Protocol(format!("public key list is not JSON: {e}")))?;
    let list = if let Some(a) = v.as_array() {
        a
    } else if let Some(a) = v.get("keys").and_then(|k| k.as_array()) {
        a
    } else {
        return Err(Refusal::Protocol(
            "public key list must be a JSON array or an object with a keys field".into(),
        ));
    };
    if list.len() > MAX_PUBLIC_KEYS {
        return Err(Refusal::Protocol(format!(
            "public key list is larger than {MAX_PUBLIC_KEYS}"
        )));
    }
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        out.push(parse_key_item(item)?);
    }
    Ok(out)
}

/// The `/v1/pqPublicKeys` list: at most one `{"algorithm":2,"domain":tag,"publicKey":hex}` per
/// domain of [`PQ_DOMAINS`], each key of [`ML_DSA_65_PK`] bytes. Anything else is refused whole.
fn parse_pq_public_keys(payload: &[u8]) -> Result<Vec<(Domain, Bytes)>, Refusal> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Item {
        algorithm: u16,
        domain: String,
        public_key: Bytes,
    }
    let items: Vec<Item> = serde_json::from_slice(payload)
        .map_err(|e| Refusal::Protocol(format!("PQ public key list: {e}")))?;
    if items.len() > PQ_DOMAINS.len() {
        return Err(Refusal::Protocol(format!(
            "PQ public key list has {} keys, more than {}",
            items.len(),
            PQ_DOMAINS.len()
        )));
    }
    let mut out: Vec<(Domain, Bytes)> = Vec::with_capacity(items.len());
    for item in items {
        if item.algorithm != ML_DSA_65 {
            return Err(Refusal::Protocol(format!(
                "unsupported PQ key algorithm {}",
                item.algorithm
            )));
        }
        let domain = domain_from_tag(&item.domain)?;
        if !PQ_DOMAINS.contains(&domain) {
            return Err(Refusal::Protocol(format!(
                "domain {} takes no ML-DSA-65 key",
                item.domain
            )));
        }
        if item.public_key.len() != ML_DSA_65_PK {
            return Err(Refusal::Protocol(format!(
                "ML-DSA-65 public key of {} is {} bytes, not {ML_DSA_65_PK}",
                item.domain,
                item.public_key.len()
            )));
        }
        if out.iter().any(|(d, _)| *d == domain) {
            return Err(Refusal::Protocol(format!(
                "PQ public key list names {} twice",
                item.domain
            )));
        }
        out.push((domain, item.public_key));
    }
    Ok(out)
}

fn parse_key_item(item: &serde_json::Value) -> Result<Address, Refusal> {
    if let Some(s) = item.as_str() {
        return parse_key_text(s);
    }
    let obj = item.as_object().ok_or_else(|| {
        Refusal::Protocol("public key entry is neither a string nor an object".into())
    })?;
    if let Some(alg) = obj.get("algorithm") {
        let n = alg
            .as_u64()
            .ok_or_else(|| Refusal::Protocol("public key algorithm is not a number".into()))?;
        if n != 1 {
            return Err(Refusal::Protocol(format!(
                "unsupported remote-signer key algorithm {n}"
            )));
        }
    }
    if let Some(a) = obj.get("address").and_then(|v| v.as_str()) {
        return parse_address_text(a);
    }
    if let Some(k) = obj
        .get("publicKey")
        .or_else(|| obj.get("pubkey"))
        .and_then(|v| v.as_str())
    {
        return parse_pubkey_text(k);
    }
    Err(Refusal::Protocol(
        "public key object needs address or publicKey".into(),
    ))
}

fn parse_key_text(s: &str) -> Result<Address, Refusal> {
    let raw = decode_hex(s)?;
    match raw.len() {
        20 => Ok(Address::from_slice(&raw)),
        33 | 64 | 65 => address_from_secp(&raw),
        _ => Err(Refusal::Protocol(format!(
            "public key entry has an unexpected length {}",
            raw.len()
        ))),
    }
}

fn parse_address_text(s: &str) -> Result<Address, Refusal> {
    s.parse()
        .map_err(|_| Refusal::Protocol("public key address is malformed".into()))
}

fn parse_pubkey_text(s: &str) -> Result<Address, Refusal> {
    address_from_secp(&decode_hex(s)?)
}

fn decode_hex(s: &str) -> Result<Vec<u8>, Refusal> {
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    hex::decode(s).map_err(|_| Refusal::Protocol("public key entry is not hex".into()))
}

pub(crate) fn address_from_secp(bytes: &[u8]) -> Result<Address, Refusal> {
    let bad = || Refusal::Protocol("public key is not a valid secp256k1 point".into());
    let mut sec1 = Vec::with_capacity(65);
    if bytes.len() == 64 {
        sec1.push(0x04);
    }
    sec1.extend_from_slice(bytes);
    // SEC1 compressed (0x02/0x03, 33 bytes) or uncompressed (0x04, 65 bytes) only: libsecp256k1
    // also parses the hybrid 0x06/0x07 form, which is not accepted here.
    match (sec1.len(), sec1.first()) {
        (33, Some(0x02 | 0x03)) | (65, Some(0x04)) => {}
        _ => return Err(bad()),
    }
    let key = secp256k1::PublicKey::from_slice(&sec1).map_err(|_| bad())?;
    let hash = keccak256(&key.serialize_uncompressed()[1..]);
    Ok(Address::from_slice(&hash[12..]))
}

pub(crate) enum PostError {
    Transient(String),
    Timeout,
    Ambiguous(&'static str),
    Protocol(String),
}

fn tls_io(e: std::io::Error, body_started: bool) -> PostError {
    let msg = e.to_string();
    if e.kind() == std::io::ErrorKind::InvalidData
        || msg.contains("certificate")
        || msg.contains("Certificate")
        || msg.contains("peer is incompatible")
    {
        return PostError::Protocol(msg);
    }
    io_after_start(e, body_started)
}

/// The wait before retry `attempt + 1` after a 429, a 503 or a transient failure: 100 ms
/// doubling per attempt, at most 500 ms and never more than the request timeout.
fn retry_wait(attempt: u32, timeout: Duration) -> Duration {
    let step = Duration::from_millis(100).saturating_mul(1u32 << attempt.saturating_sub(1).min(8));
    step.min(Duration::from_millis(500)).min(timeout)
}

/// The wait before a retry after a 429 or 503 (retry follow-up): the signer's `Retry-After`
/// when it asks for longer than the backoff, still at most 500 ms and never more than the
/// request timeout, so a signer cannot push a signing attempt past the slot.
fn retry_wait_after(attempt: u32, retry_after: Option<Duration>, timeout: Duration) -> Duration {
    let base = retry_wait(attempt, timeout);
    retry_after.map_or(base, |r| {
        r.max(base).min(Duration::from_millis(500)).min(timeout)
    })
}

/// `Retry-After` in delta-seconds from a raw reply; an HTTP-date or a bad value is ignored.
fn parse_retry_after(buf: &[u8]) -> Option<Duration> {
    let text = std::str::from_utf8(buf).ok()?;
    let head = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .map_or(text, |(h, _)| h);
    head.lines().skip(1).find_map(|line| {
        let (n, v) = line.split_once(':')?;
        if !n.trim().eq_ignore_ascii_case("retry-after") {
            return None;
        }
        v.trim().parse::<u64>().ok().map(Duration::from_secs)
    })
}

/// Each resolved address in order until one connects, so a dead first address does not
/// fail every attempt; all of them share the request deadline.
pub(crate) fn connect_any(addrs: &[SocketAddr], deadline: Instant) -> Result<TcpStream, PostError> {
    let mut last = PostError::Transient("no address".into());
    for a in addrs {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(PostError::Timeout);
        }
        match TcpStream::connect_timeout(a, left) {
            Ok(s) => return Ok(s),
            Err(e) => last = PostError::Transient(e.to_string()),
        }
    }
    Err(last)
}

fn http(
    target: &Target,
    method: &str,
    body: &[u8],
    timeout: Duration,
    tls: Option<&Arc<ClientConfig>>,
    token: Option<&BearerToken>,
) -> Result<(u16, Vec<u8>), PostError> {
    http_reply(target, method, body, timeout, tls, token).map(|(status, b, _)| (status, b))
}

/// Status, body and `Retry-After` of one request.
type Reply = (u16, Vec<u8>, Option<Duration>);

/// A socket whose read and write timeouts can be set (TCP or a local socket).
trait Timeouts {
    fn read_within(&self, t: Duration) -> std::io::Result<()>;
    fn write_within(&self, t: Duration) -> std::io::Result<()>;
}

impl Timeouts for TcpStream {
    fn read_within(&self, t: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(t))
    }
    fn write_within(&self, t: Duration) -> std::io::Result<()> {
        self.set_write_timeout(Some(t))
    }
}

impl Timeouts for UnixStream {
    fn read_within(&self, t: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(t))
    }
    fn write_within(&self, t: Duration) -> std::io::Result<()> {
        self.set_write_timeout(Some(t))
    }
}

/// A socket whose every read and write (TLS handshake included) waits at most the time left
/// to one request deadline, so a signer that trickles bytes cannot hold the caller past it.
pub(crate) struct Bounded<S> {
    pub(crate) inner: S,
    pub(crate) deadline: Instant,
}

impl<S> Bounded<S> {
    fn left(&self) -> std::io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        Ok(left)
    }
}

impl<S: Read + Timeouts> Read for Bounded<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read_within(self.left()?)?;
        self.inner.read(buf)
    }
}

impl<S: Write + Timeouts> Write for Bounded<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write_within(self.left()?)?;
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// The addresses of `host:port`, waiting at most until `deadline` for name resolution.
pub(crate) fn resolve(
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<Vec<SocketAddr>, PostError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let name = (host.to_string(), port);
    // ponytail: a stalled resolver keeps this thread until getaddrinfo gives up; the caller
    // no longer waits for it. A shared resolver pool if signer DNS ever stalls often.
    std::thread::spawn(move || {
        let _ = tx.send(name.to_socket_addrs().map(Iterator::collect));
    });
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(addrs)) => Ok(addrs),
        Ok(Err(e)) => Err(PostError::Transient(e.to_string())),
        Err(_) => Err(PostError::Timeout),
    }
}

fn http_reply(
    target: &Target,
    method: &str,
    body: &[u8],
    timeout: Duration,
    tls: Option<&Arc<ClientConfig>>,
    token: Option<&BearerToken>,
) -> Result<Reply, PostError> {
    // one deadline for the whole request: resolution, connect, TLS handshake, write and read
    let deadline = Instant::now() + timeout;
    if let Some(sock) = &target.unix {
        let inner = UnixStream::connect(sock).map_err(|e| PostError::Transient(e.to_string()))?;
        let s = Bounded { inner, deadline };
        return exchange(s, "localhost", target, method, body, deadline, token);
    }
    let addrs = resolve(&target.host, target.port, deadline)?;
    let tcp = Bounded {
        inner: connect_any(&addrs, deadline)?,
        deadline,
    };
    let default_port = if target.tls { 443 } else { 80 };
    let host = if target.port == default_port {
        url_host(&target.host)
    } else {
        format!("{}:{}", url_host(&target.host), target.port)
    };
    enum Stream {
        Plain(Bounded<TcpStream>),
        // boxed: a TLS stream is much larger than a plain one (clippy large_enum_variant)
        Tls(Box<StreamOwned<ClientConnection, Bounded<TcpStream>>>),
    }
    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self {
                Self::Plain(s) => s.read(buf),
                Self::Tls(s) => s.read(buf),
            }
        }
    }
    impl Write for Stream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            match self {
                Self::Plain(s) => s.write(buf),
                Self::Tls(s) => s.write(buf),
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            match self {
                Self::Plain(s) => s.flush(),
                Self::Tls(s) => s.flush(),
            }
        }
    }
    let stream = if let Some(cfg) = tls {
        let name = ServerName::try_from(target.host.clone()).map_err(|_| {
            PostError::Protocol("remote signer URL is not a valid TLS server name".into())
        })?;
        let mut conn = ClientConnection::new(Arc::clone(cfg), name)
            .map_err(|e| PostError::Protocol(e.to_string()))?;
        let mut tcp = tcp;
        // handshake before the request: rustls buffers plaintext written mid-handshake, so a
        // handshake that runs out of time would otherwise read as a request already sent
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp).map_err(|e| tls_io(e, false))?;
        }
        static CLASSICAL: xone_tls::WarnOnce = xone_tls::WarnOnce::new(false);
        xone_tls::report("remote signer", &CLASSICAL, &conn);
        Stream::Tls(Box::new(StreamOwned::new(conn, tcp)))
    } else {
        Stream::Plain(tcp)
    };
    exchange(stream, &host, target, method, body, deadline, token)
}

/// Write one request on an open stream and read the reply before `deadline`.
fn exchange<S: Read + Write>(
    mut stream: S,
    host: &str,
    target: &Target,
    method: &str,
    body: &[u8],
    deadline: Instant,
    token: Option<&BearerToken>,
) -> Result<Reply, PostError> {
    // zeroizing: the header carries the bearer token when one is configured
    let mut header = Zeroizing::new(if method == "GET" && body.is_empty() {
        format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: xone-signer\r\n",
            target.path, host
        )
    } else {
        format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nUser-Agent: xone-signer\r\n",
            method, target.path, host, body.len()
        )
    });
    if let Some(t) = token {
        header.push_str(&t.header_line());
    }
    header.push_str("\r\n");
    if let Err(e) = stream.write_all(header.as_bytes()) {
        return Err(tls_io(e, false));
    }
    if !body.is_empty() {
        if let Err(e) = stream.write_all(body).and_then(|_| stream.flush()) {
            return Err(tls_io(e, true));
        }
    } else if let Err(e) = stream.flush() {
        return Err(tls_io(e, false));
    }

    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        if Instant::now() >= deadline {
            return Err(PostError::Timeout);
        }
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err(PostError::Timeout);
            }
            Err(_) if buf.is_empty() => {
                return Err(PostError::Ambiguous(
                    "connection dropped after the request was sent",
                ));
            }
            Err(_) => break, // response already in buf; a RST after FIN is common
        }
        if buf.len() > 1_048_576 {
            return Err(PostError::Protocol("response is larger than 1 MiB".into()));
        }
    }
    if buf.is_empty() {
        return Err(PostError::Ambiguous(
            "empty response after the request was sent",
        ));
    }
    let (status, b) = parse_http(&buf)?;
    Ok((status, b, parse_retry_after(&buf)))
}

fn io_after_start(e: std::io::Error, body_started: bool) -> PostError {
    if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock {
        if body_started {
            PostError::Ambiguous("timed out while sending the signing request")
        } else {
            PostError::Timeout
        }
    } else if body_started {
        PostError::Ambiguous("connection dropped while sending the signing request")
    } else {
        PostError::Transient(e.to_string())
    }
}

pub(crate) fn parse_http(buf: &[u8]) -> Result<(u16, Vec<u8>), PostError> {
    let text = std::str::from_utf8(buf)
        .map_err(|_| PostError::Protocol("response is not UTF-8".into()))?;
    let (head, rest) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| PostError::Protocol("HTTP response has no header terminator".into()))?;
    let status_line = head.lines().next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let _ver = parts.next();
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| PostError::Protocol("HTTP status line is unreadable".into()))?;
    let mut len: Option<usize> = None;
    let mut chunked = false;
    for line in head.lines().skip(1) {
        let (n, v) = match line.split_once(':') {
            Some((n, v)) => (n, v),
            None => continue,
        };
        if n.eq_ignore_ascii_case("content-length") {
            len =
                Some(v.trim().parse().map_err(|_| {
                    PostError::Protocol("HTTP Content-Length is unreadable".into())
                })?);
        } else if n.eq_ignore_ascii_case("transfer-encoding") {
            // only chunked is understood; another coding is not read as plain bytes
            if v.trim().eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else {
                return Err(PostError::Protocol(
                    "HTTP Transfer-Encoding is not supported".into(),
                ));
            }
        }
    }
    let body = rest.as_bytes();
    if chunked {
        return Ok((status, dechunk(body)?));
    }
    let body = match len {
        Some(n) if n <= body.len() => body[..n].to_vec(),
        // a cut reply is an error, not a short body
        Some(_) => {
            return Err(PostError::Protocol(
                "response body is shorter than Content-Length".into(),
            ))
        }
        None => body.to_vec(),
    };
    Ok((status, body))
}

/// A `Transfer-Encoding: chunked` body (RFC 9112 section 7.1): hex size lines, data, CRLF, a
/// final zero chunk. Extensions are ignored, trailers are not read.
fn dechunk(mut b: &[u8]) -> Result<Vec<u8>, PostError> {
    let bad = || PostError::Protocol("HTTP chunked body is malformed".into());
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n").ok_or_else(bad)?;
        let line = std::str::from_utf8(&b[..eol]).map_err(|_| bad())?;
        let size = line.split(';').next().unwrap_or("").trim();
        let n = usize::from_str_radix(size, 16).map_err(|_| bad())?;
        b = &b[eol + 2..];
        if n == 0 {
            return Ok(out);
        }
        let end = n.checked_add(2).filter(|e| *e <= b.len()).ok_or_else(bad)?;
        if &b[n..end] != b"\r\n" {
            return Err(bad());
        }
        out.extend_from_slice(&b[..n]);
        b = &b[end..];
    }
}

/// The checks every answer to a signing request takes: the status, the envelope version, and the
/// algorithm, domain and digest echoed back.
fn response(
    status: u16,
    payload: &[u8],
    fence: FencingToken,
    algorithm: u16,
    domain: Domain,
    digest: &B256,
) -> Result<SignResponse, Refusal> {
    if status == 429 || status == 503 {
        return Err(Refusal::Transient {
            attempts: 1,
            last: format!("HTTP {status}"),
        });
    }
    if status == 409 {
        if let Ok(err) = serde_json::from_slice::<ErrorBody>(payload) {
            if err.error == "stale_fence" {
                return Err(Refusal::StaleFence {
                    presented: FencingToken(err.presented.unwrap_or(fence.0)),
                    current: FencingToken(err.current.unwrap_or(fence.0)),
                });
            }
        }
        return Err(Refusal::Http(409));
    }
    if status != 200 {
        return Err(Refusal::Http(status));
    }
    let rsp: SignResponse = serde_json::from_slice(payload)
        .map_err(|e| Refusal::Protocol(format!("bad response JSON: {e}")))?;
    if rsp.version != ENVELOPE_VERSION {
        return Err(Refusal::Protocol(format!(
            "unsupported envelope version {}",
            rsp.version
        )));
    }
    if rsp.algorithm != algorithm {
        return Err(Refusal::Protocol(format!(
            "algorithm {} is not {}",
            rsp.algorithm, algorithm
        )));
    }
    if domain_from_tag(&rsp.domain)? != domain {
        return Err(Refusal::Protocol(format!(
            "response domain {} does not match the request {}",
            rsp.domain,
            domain.tag()
        )));
    }
    if rsp.digest != *digest {
        return Err(Refusal::Protocol(
            "response digest does not match the request".into(),
        ));
    }
    Ok(rsp)
}

fn interpret(
    status: u16,
    payload: &[u8],
    req: &SignRequest,
    algorithm: AlgorithmId,
    expected: Option<Address>,
) -> Result<Signature, Refusal> {
    let rsp = response(
        status,
        payload,
        req.fence,
        algorithm.id(),
        req.domain,
        &req.digest,
    )?;
    // Canonical XDPoS refuses a high-S vote, timeout or seal (`hasLowS`, engine_v2/utils.go),
    // so a reply must be the 65-byte `r || s || v` form a local signer gives: v in {0, 1}, low S.
    let low_s = rsp.signature.len() == 65
        && rsp.signature[64] <= 1
        && secp256k1::ecdsa::Signature::from_compact(&rsp.signature[..64]).is_ok_and(|mut c| {
            let raw = c.serialize_compact();
            c.normalize_s();
            c.serialize_compact() == raw
        });
    if !low_s {
        return Err(Refusal::Protocol(
            "signature is not 65 bytes with v in {0, 1} and low S".into(),
        ));
    }
    let sig = Signature {
        algorithm,
        bytes: rsp.signature,
    };
    if let Some(want) = expected {
        let got = Secp256k1Verifier
            .recover(req.domain, &req.digest, &sig)
            .map_err(Refusal::Backend)?;
        if got != want {
            return Err(Refusal::Protocol(format!(
                "signature recovers {got}, not the configured address {want}"
            )));
        }
    }
    Ok(sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LocalSigner;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::thread;
    use std::time::Duration;
    use xone_primitives::Signer;

    /// chunked replies decode; a cut body and an unknown coding are protocol errors.
    #[test]
    fn parse_http_decodes_chunked_and_refuses_short_bodies() {
        let ok = |r: Result<(u16, Vec<u8>), PostError>| match r {
            Ok(v) => v,
            Err(_) => panic!("expected a body"),
        };
        let proto = |r: Result<(u16, Vec<u8>), PostError>| matches!(r, Err(PostError::Protocol(_)));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3;x=1\r\n:1}\r\n0\r\n\r\n";
        assert_eq!(ok(parse_http(chunked)), (200, b"{\"a\":1}".to_vec()));
        assert!(proto(parse_http(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nabc"
        )));
        assert!(proto(parse_http(
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n{\"a\":1}"
        )));
        assert!(proto(parse_http(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nxx"
        )));
        assert_eq!(
            ok(parse_http(
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"a\":1}"
            )),
            (200, b"{\"a\":1}".to_vec())
        );
    }

    /// retries wait a growing, capped step; a dead first address falls through to the next.
    #[test]
    fn retries_wait_and_every_address_is_tried() {
        let t = Duration::from_secs(5);
        assert_eq!(retry_wait(1, t), Duration::from_millis(100));
        assert_eq!(retry_wait(2, t), Duration::from_millis(200));
        assert_eq!(retry_wait(9, t), Duration::from_millis(500));
        assert_eq!(
            retry_wait(3, Duration::from_millis(50)),
            Duration::from_millis(50)
        );
        let open = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = closed.local_addr().unwrap();
        drop(closed);
        let addrs = [dead, open.local_addr().unwrap()];
        assert!(connect_any(&addrs, Instant::now() + Duration::from_secs(1)).is_ok());
        assert!(connect_any(&addrs[..1], Instant::now() + Duration::from_secs(1)).is_err());
        assert!(connect_any(&[], Instant::now() + Duration::from_secs(1)).is_err());
    }

    fn extract_body(buf: &[u8]) -> Vec<u8> {
        let text = std::str::from_utf8(buf).unwrap_or("");
        if let Some((_, rest)) = text.split_once("\r\n\r\n") {
            rest.as_bytes().to_vec()
        } else {
            buf.to_vec()
        }
    }

    /// Read a complete request so closing the socket cannot discard the response with a reset.
    fn read_request(stream: &mut impl Read) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = stream.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            let complete = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|head| {
                let text = std::str::from_utf8(&buf[..head]).unwrap_or("");
                let body = text
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        if name.eq_ignore_ascii_case("content-length") {
                            value.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                head + 4 + body
            });
            if complete.is_some_and(|end| buf.len() >= end) {
                break;
            }
        }
        buf
    }

    fn serve_n(
        n: usize,
        mut handle: impl FnMut(&[u8]) -> (u16, Vec<u8>) + Send + 'static,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/v1/sign");
        let h = thread::spawn(move || {
            for _ in 0..n {
                let Ok((mut s, _)) = listener.accept() else {
                    return;
                };
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let buf = read_request(&mut s);
                let body = extract_body(&buf);
                let (status, payload) = handle(&body);
                let rsp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = s.write_all(rsp.as_bytes());
                let _ = s.write_all(&payload);
            }
        });
        (url, h)
    }

    fn req(signer: &LocalSigner, fence: u64) -> (SignRequest, Signature) {
        let digest = B256::repeat_byte(7);
        let domain = Domain::VoteV2;
        let sig = signer.sign(domain, &digest).unwrap();
        (
            SignRequest {
                domain,
                digest,
                fence: FencingToken(fence),
            },
            sig,
        )
    }

    fn ok_body(req: &SignRequest, sig: &Signature) -> Vec<u8> {
        serde_json::to_vec(&SignResponse {
            version: ENVELOPE_VERSION,
            algorithm: AlgorithmId::Secp256k1Keccak.id(),
            domain: req.domain.tag().to_string(),
            digest: req.digest,
            signature: sig.bytes.clone(),
        })
        .unwrap()
    }

    #[test]
    fn a_valid_envelope_is_signed_and_the_signature_recovers() {
        let local = LocalSigner::generate().unwrap();
        let want = local.address();
        let (request, sig) = req(&local, 3);
        let body = ok_body(&request, &sig);
        let (url, h) = serve_n(1, move |_| (200, body.clone()));
        let client = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, Some(want)).unwrap();
        let got = client.sign(&request).unwrap();
        assert_eq!(got, sig);
        h.join().unwrap();
    }

    #[test]
    fn a_high_s_short_or_bad_v_reply_is_refused() {
        let local = LocalSigner::generate().unwrap();
        let want = local.address();
        let (request, sig) = req(&local, 3);
        let ok = |b: &[u8]| {
            let s = Signature {
                algorithm: AlgorithmId::Secp256k1Keccak,
                bytes: b.to_vec().into(),
            };
            let body = ok_body(&request, &s);
            interpret(
                200,
                &body,
                &request,
                AlgorithmId::Secp256k1Keccak,
                Some(want),
            )
        };
        assert_eq!(ok(&sig.bytes).unwrap(), sig);
        // the high-S twin (r, N - s, v ^ 1) recovers the same address
        let c = secp256k1::ecdsa::Signature::from_compact(&sig.bytes[..64]).unwrap();
        let n = alloy_primitives::U256::from_be_bytes(secp256k1::constants::CURVE_ORDER);
        let s = alloy_primitives::U256::from_be_slice(&c.serialize_compact()[32..]);
        let mut twin = sig.bytes.to_vec();
        twin[32..64].copy_from_slice(&(n - s).to_be_bytes::<32>());
        twin[64] ^= 1;
        assert!(matches!(ok(&twin), Err(Refusal::Protocol(_))), "high S");
        let mut bad_v = sig.bytes.to_vec();
        bad_v[64] += 27;
        assert!(matches!(ok(&bad_v), Err(Refusal::Protocol(_))), "v 27/28");
        assert!(
            matches!(ok(&sig.bytes[..64]), Err(Refusal::Protocol(_))),
            "64 bytes"
        );
    }

    // P4: an accepted reply is exactly 65 bytes, v in {0, 1}, s <= N/2 (checked with
    // U256, not libsecp), and comes back byte for byte; the honest reply is always accepted.
    // The mutator makes the high-S twin, which recovers the same address.
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(10_000))]
        #[test]
        fn only_a_canonical_65_byte_reply_is_accepted(
            digest in proptest::prelude::any::<[u8; 32]>(),
            len in 63usize..=67,
            v in proptest::option::of(proptest::prelude::any::<u8>()),
            high_s in proptest::prelude::any::<bool>(),
        ) {
            use alloy_primitives::U256;
            let local = LocalSigner::from_dev_seed("p4-remote-reply").unwrap();
            let request = SignRequest {
                domain: Domain::VoteV2,
                digest: B256::from(digest),
                fence: FencingToken(1),
            };
            let honest = local.sign(request.domain, &request.digest).unwrap();
            let n = U256::from_be_bytes(secp256k1::constants::CURVE_ORDER);
            let mut b = honest.bytes.to_vec();
            if high_s {
                let s = U256::from_be_slice(&b[32..64]);
                b[32..64].copy_from_slice(&(n - s).to_be_bytes::<32>());
                b[64] ^= 1;
            }
            if let Some(v) = v {
                b[64] = v;
            }
            b.resize(len, 0x5a);
            let reply = Signature { algorithm: AlgorithmId::Secp256k1Keccak, bytes: b.clone().into() };
            let got = interpret(200, &ok_body(&request, &reply), &request, AlgorithmId::Secp256k1Keccak, Some(local.address()));
            if let Ok(sig) = &got {
                proptest::prop_assert_eq!(b.len(), 65);
                proptest::prop_assert!(b[64] <= 1, "v = {}", b[64]);
                proptest::prop_assert!(U256::from_be_slice(&b[32..64]) <= n >> 1, "high S accepted");
                proptest::prop_assert_eq!(&sig.bytes[..], &b[..]);
            }
            if b == honest.bytes[..] {
                proptest::prop_assert_eq!(got, Ok(honest));
            }
        }
    }

    // P4: interpret key binding: a reply bound to an address is refused when it is a
    // valid, canonical signature of another key; the held key is always accepted. This does not
    // cover the producer.rs load_runtime_signer rebinding; see
    // remote_swap_tests::a_swap_without_an_address_refuses_a_reply_from_another_key.
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(10_000))]
        #[test]
        fn a_reply_from_another_key_is_refused(
            digest in proptest::prelude::any::<[u8; 32]>(),
            a in "[a-z]{1,8}",
            b in "[a-z]{1,8}",
        ) {
            let (held, other) = (
                LocalSigner::from_dev_seed(&a).unwrap(),
                LocalSigner::from_dev_seed(&b).unwrap(),
            );
            let request = SignRequest {
                domain: Domain::VoteV2,
                digest: B256::from(digest),
                fence: FencingToken(1),
            };
            let go = |who: &LocalSigner| {
                let sig = who.sign(request.domain, &request.digest).unwrap();
                interpret(200, &ok_body(&request, &sig), &request, AlgorithmId::Secp256k1Keccak, Some(held.address()))
            };
            proptest::prop_assert!(go(&held).is_ok());
            if held.address() != other.address() {
                proptest::prop_assert!(matches!(go(&other), Err(Refusal::Protocol(_))));
            }
        }
    }

    #[test]
    fn a_stale_fence_is_refused() {
        let (url, h) = serve_n(1, |_| {
            (
                409,
                br#"{"error":"stale_fence","presented":1,"current":9}"#.to_vec(),
            )
        });
        let client = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, None).unwrap();
        let err = client
            .sign(&SignRequest {
                domain: Domain::VoteV2,
                digest: B256::ZERO,
                fence: FencingToken(1),
            })
            .unwrap_err();
        assert_eq!(
            err,
            Refusal::StaleFence {
                presented: FencingToken(1),
                current: FencingToken(9),
            }
        );
        h.join().unwrap();
    }

    #[test]
    fn a_domain_mismatch_is_a_protocol_error() {
        let local = LocalSigner::generate().unwrap();
        let (request, sig) = req(&local, 1);
        let mut body = ok_body(&request, &sig);
        // swap the echoed domain
        let mut rsp: SignResponse = serde_json::from_slice(&body).unwrap();
        rsp.domain = Domain::TimeoutV2.tag().to_string();
        body = serde_json::to_vec(&rsp).unwrap();
        let (url, h) = serve_n(1, move |_| (200, body.clone()));
        let client = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, None).unwrap();
        let err = client.sign(&request).unwrap_err();
        assert!(
            matches!(err, Refusal::Protocol(ref s) if s.contains("domain")),
            "{err}"
        );
        h.join().unwrap();
    }

    #[test]
    fn a_timeout_is_not_retried() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/v1/sign");
        let h = thread::spawn(move || {
            let _c = listener.accept();
            thread::sleep(Duration::from_millis(400));
        });
        let client = HttpRemoteSigner::new(&url, Duration::from_millis(50), 3, None).unwrap();
        let err = client
            .sign(&SignRequest {
                domain: Domain::VoteV2,
                digest: B256::ZERO,
                fence: FencingToken(1),
            })
            .unwrap_err();
        assert_eq!(err, Refusal::Timeout);
        let _ = h.join();
    }

    /// A signer that accepts and then trickles a TLS record one byte at a time never
    /// lets a per-syscall timeout fire; the request deadline still ends `sign` near `timeout`.
    #[test]
    fn a_trickled_tls_handshake_ends_at_the_request_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("https://{addr}/v1/sign");
        let h = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            // a handshake record header announcing 16 KiB, then one byte per 20 ms for 2 s
            let _ = s.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]);
            for _ in 0..100 {
                if s.write_all(&[0]).is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
        });
        let client = HttpRemoteSigner::new(&url, Duration::from_millis(150), 0, None).unwrap();
        let t = Instant::now();
        let err = client
            .sign(&SignRequest {
                domain: Domain::VoteV2,
                digest: B256::ZERO,
                fence: FencingToken(1),
            })
            .unwrap_err();
        let took = t.elapsed();
        assert_eq!(err, Refusal::Timeout);
        assert!(took < Duration::from_millis(600), "{took:?}");
        drop(client);
        let _ = h.join();
    }

    /// Retry follow-up: `Retry-After` delta-seconds stretch the wait, capped at 500 ms and
    /// the timeout; an HTTP-date falls back to the backoff.
    #[test]
    fn retry_after_is_read_and_capped() {
        let r = |raw: &[u8]| parse_retry_after(raw);
        assert_eq!(
            r(b"HTTP/1.1 429 X\r\nretry-after: 2\r\nContent-Length: 0\r\n\r\n"),
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            r(b"HTTP/1.1 503 X\r\nRetry-After: Wed, 21 Oct 2015 07:28:00 GMT\r\n\r\n"),
            None
        );
        assert_eq!(
            r(b"HTTP/1.1 503 X\r\n\r\nRetry-After: 3"),
            None,
            "body is not a header"
        );
        let t = Duration::from_secs(2);
        assert_eq!(retry_wait_after(1, None, t), retry_wait(1, t));
        assert_eq!(
            retry_wait_after(1, Some(Duration::from_secs(1)), t),
            Duration::from_millis(500)
        );
        assert_eq!(
            retry_wait_after(1, Some(Duration::from_secs(1)), Duration::from_millis(200)),
            Duration::from_millis(200)
        );
        assert_eq!(
            retry_wait_after(2, Some(Duration::ZERO), t),
            retry_wait(2, t)
        );
    }

    #[test]
    fn a_429_with_retry_after_waits_before_the_retry() {
        let local = LocalSigner::generate().unwrap();
        let want = local.address();
        let (request, sig) = req(&local, 5);
        let body = ok_body(&request, &sig);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1/sign", listener.local_addr().unwrap());
        let h = thread::spawn(move || {
            let mut at = Vec::new();
            for i in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = read_request(&mut s);
                at.push(std::time::Instant::now());
                let rsp = if i == 0 {
                    b"HTTP/1.1 429 X\r\nRetry-After: 1\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy".to_vec()
                } else {
                    let mut v = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    v.extend_from_slice(&body);
                    v
                };
                let _ = s.write_all(&rsp);
            }
            at[1].duration_since(at[0])
        });
        let client = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 2, Some(want)).unwrap();
        assert_eq!(client.sign(&request).unwrap(), sig);
        let gap = h.join().unwrap();
        assert!(
            gap >= Duration::from_millis(450),
            "retried after {gap:?}, not ~500 ms"
        );
    }

    #[test]
    fn a_transient_503_is_retried_then_signed() {
        let local = LocalSigner::generate().unwrap();
        let want = local.address();
        let (request, sig) = req(&local, 4);
        let body = ok_body(&request, &sig);
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let hits2 = hits.clone();
        let (url, h) = serve_n(2, move |_| {
            if hits2.fetch_add(1, Ordering::SeqCst) == 0 {
                (503, b"busy".to_vec())
            } else {
                (200, body.clone())
            }
        });
        let client = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 2, Some(want)).unwrap();
        assert_eq!(client.sign(&request).unwrap(), sig);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        h.join().unwrap();
    }

    #[test]
    fn an_empty_response_after_the_write_is_ambiguous_and_not_retried() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/v1/sign");
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let hits2 = hits.clone();
        let h = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            hits2.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            drop(s);
        });
        let client = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 3, None).unwrap();
        let err = client
            .sign(&SignRequest {
                domain: Domain::VoteV2,
                digest: B256::ZERO,
                fence: FencingToken(1),
            })
            .unwrap_err();
        assert!(matches!(err, Refusal::Ambiguous(_)), "{err}");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "must not retry");
        let _ = h.join();
    }

    #[test]
    fn a_connect_failure_is_transient() {
        let client = HttpRemoteSigner::new(
            "http://127.0.0.1:1/v1/sign",
            Duration::from_millis(100),
            1,
            None,
        )
        .unwrap();
        let err = client
            .sign(&SignRequest {
                domain: Domain::VoteV2,
                digest: B256::ZERO,
                fence: FencingToken(1),
            })
            .unwrap_err();
        assert!(
            matches!(err, Refusal::Transient { attempts: 2, .. }),
            "{err}"
        );
    }

    #[test]
    fn userinfo_is_refused_and_plaintext_needs_an_override() {
        let creds = HttpRemoteSigner::new(
            "http://user:s3cret@127.0.0.1:9/sign",
            DEFAULT_TIMEOUT,
            0,
            None,
        )
        .unwrap_err();
        assert!(!creds.contains("s3cret"), "{creds}");
        assert!(creds.contains("credentials"), "{creds}");
        let https =
            HttpRemoteSigner::new("https://signer.example/sign", DEFAULT_TIMEOUT, 0, None).unwrap();
        assert_eq!(https.url(), "https://signer.example:443/sign");
        let plain = HttpRemoteSigner::new("http://signer.example/sign", DEFAULT_TIMEOUT, 0, None)
            .unwrap_err();
        assert!(plain.contains("allow-http"), "{plain}");
        assert!(!plain.contains("s3cret"), "{plain}");
        let allowed = HttpRemoteSigner::with_tls(
            "http://signer.example/sign",
            DEFAULT_TIMEOUT,
            0,
            None,
            &TlsOptions {
                allow_http: true,
                ..TlsOptions::default()
            },
        )
        .unwrap();
        assert_eq!(allowed.url(), "http://signer.example:80/sign");
    }

    #[test]
    fn display_and_errors_do_not_carry_userinfo() {
        let s =
            HttpRemoteSigner::new("http://127.0.0.1:9/v1/sign", DEFAULT_TIMEOUT, 0, None).unwrap();
        assert_eq!(s.url(), "http://127.0.0.1:9/v1/sign");
        let shown = format!("{s:?}");
        assert!(!shown.contains("password"));
        assert!(!shown.contains("secret"));
    }

    fn serve_http(
        n: usize,
        mut handle: impl FnMut(&str, &[u8]) -> (u16, Vec<u8>) + Send + 'static,
    ) -> (
        String,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/v1/sign");
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let h = thread::spawn(move || {
            for _ in 0..n {
                let Ok((mut s, _)) = listener.accept() else {
                    return;
                };
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let buf = read_request(&mut s);
                let text = std::str::from_utf8(&buf).unwrap_or("");
                let line = text.lines().next().unwrap_or("").to_string();
                seen2.lock().unwrap().push(line.clone());
                let body = extract_body(&buf);
                let (status, payload) = handle(&line, &body);
                let rsp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = s.write_all(rsp.as_bytes());
                let _ = s.write_all(&payload);
            }
        });
        (url, seen, h)
    }

    #[test]
    fn health_does_not_request_a_signature() {
        let (url, seen, h) = serve_http(1, |line, _| {
            assert!(line.starts_with("GET /upcheck "), "{line}");
            (200, b"OK".to_vec())
        });
        let client = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, None).unwrap();
        client.health().unwrap();
        assert!(client.last_ok_ms().is_some());
        let lines = seen.lock().unwrap().clone();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("GET /upcheck "), "{lines:?}");
        assert!(!lines
            .iter()
            .any(|l| l.contains("POST") || l.contains("/v1/sign")));
        h.join().unwrap();
    }

    #[test]
    fn health_timeout_and_non_200_are_typed_and_recover() {
        // non-200
        let (url, _, h) = serve_http(1, |_, _| (503, b"busy".to_vec()));
        let client = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, None).unwrap();
        assert_eq!(client.health().unwrap_err(), Refusal::Http(503));
        assert!(client.last_ok_ms().is_none());
        h.join().unwrap();

        // timeout
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/v1/sign");
        let h = thread::spawn(move || {
            let _c = listener.accept();
            thread::sleep(Duration::from_millis(400));
        });
        let client = HttpRemoteSigner::new(&url, Duration::from_millis(50), 0, None).unwrap();
        assert_eq!(client.health().unwrap_err(), Refusal::Timeout);
        assert!(client.last_ok_ms().is_none());
        let _ = h.join();

        // recovery: 503 then 200
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let hits2 = hits.clone();
        let (url, _, h) = serve_http(2, move |_, _| {
            if hits2.fetch_add(1, Ordering::SeqCst) == 0 {
                (500, b"down".to_vec())
            } else {
                (200, b"OK".to_vec())
            }
        });
        let client = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, None).unwrap();
        assert_eq!(client.health().unwrap_err(), Refusal::Http(500));
        client.health().unwrap();
        assert!(client.last_ok_ms().is_some());
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        h.join().unwrap();
    }

    fn openssl(args: &[&str]) {
        let out = std::process::Command::new("openssl")
            .args(args)
            .output()
            .expect("openssl");
        assert!(
            out.status.success(),
            "openssl {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    struct TlsFiles {
        ca: PathBuf,
        server: PathBuf,
        server_key: PathBuf,
        expired: PathBuf,
        expired_key: PathBuf,
        other: PathBuf,
        other_key: PathBuf,
        client: PathBuf,
        client_key: PathBuf,
        enc_key: PathBuf,
        password: PathBuf,
        _dir: tempfile::TempDir,
    }

    fn mint_tls() -> TlsFiles {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n);
        let s = |n: &str| p(n).to_str().unwrap().to_string();
        std::fs::write(
            p("san.cnf"),
            "[v3]\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
        )
        .unwrap();
        openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            &s("ca.key"),
            "-out",
            &s("ca.pem"),
            "-days",
            "2",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-nodes",
            "-subj",
            "/CN=xone-test-ca",
        ]);
        openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-keyout",
            &s("server.key"),
            "-out",
            &s("server.csr"),
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ]);
        openssl(&[
            "x509",
            "-req",
            "-in",
            &s("server.csr"),
            "-CA",
            &s("ca.pem"),
            "-CAkey",
            &s("ca.key"),
            "-CAcreateserial",
            "-out",
            &s("server.pem"),
            "-days",
            "2",
            "-extfile",
            &s("san.cnf"),
            "-extensions",
            "v3",
        ]);
        openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-keyout",
            &s("expired.key"),
            "-out",
            &s("expired.csr"),
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ]);
        // An already expired certificate. `x509 -days -1` is refused by newer OpenSSL ("end date
        // before start date"), so `openssl ca` signs it with explicit past dates instead.
        std::fs::write(p("index.txt"), "").unwrap();
        std::fs::write(p("serial"), "01\n").unwrap();
        std::fs::write(
            p("ca.cnf"),
            format!(
                "[ca]\ndefault_ca=d\n[d]\ndatabase={}\nnew_certs_dir={}\ncertificate={}\nprivate_key={}\nserial={}\ndefault_md=sha256\npolicy=p\nunique_subject=no\n[p]\ncommonName=supplied\n",
                s("index.txt"),
                dir.path().to_str().unwrap(),
                s("ca.pem"),
                s("ca.key"),
                s("serial")
            ),
        )
        .unwrap();
        openssl(&[
            "ca",
            "-batch",
            "-notext",
            "-config",
            &s("ca.cnf"),
            "-startdate",
            "20200101000000Z",
            "-enddate",
            "20200102000000Z",
            "-in",
            &s("expired.csr"),
            "-out",
            &s("expired.pem"),
            "-extfile",
            &s("san.cnf"),
            "-extensions",
            "v3",
        ]);
        openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            &s("other-ca.key"),
            "-out",
            &s("other-ca.pem"),
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=other-ca",
        ]);
        openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-keyout",
            &s("other.key"),
            "-out",
            &s("other.csr"),
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ]);
        openssl(&[
            "x509",
            "-req",
            "-in",
            &s("other.csr"),
            "-CA",
            &s("other-ca.pem"),
            "-CAkey",
            &s("other-ca.key"),
            "-CAcreateserial",
            "-out",
            &s("other.pem"),
            "-days",
            "2",
            "-extfile",
            &s("san.cnf"),
            "-extensions",
            "v3",
        ]);
        openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-keyout",
            &s("client.key"),
            "-out",
            &s("client.csr"),
            "-nodes",
            "-subj",
            "/CN=xone-client",
        ]);
        openssl(&[
            "x509",
            "-req",
            "-in",
            &s("client.csr"),
            "-CA",
            &s("ca.pem"),
            "-CAkey",
            &s("ca.key"),
            "-CAcreateserial",
            "-out",
            &s("client.pem"),
            "-days",
            "2",
            "-extfile",
            &s("san.cnf"),
            "-extensions",
            "v3",
        ]);
        openssl(&[
            "pkcs8",
            "-topk8",
            "-in",
            &s("client.key"),
            "-out",
            &s("client.enc.key"),
            "-passout",
            "pass:super-secret-pass-w0rd",
        ]);
        std::fs::write(p("key.pass"), "super-secret-pass-w0rd\n").unwrap();
        for k in [
            "server.key",
            "expired.key",
            "other.key",
            "client.key",
            "client.enc.key",
        ] {
            std::fs::set_permissions(p(k), std::os::unix::fs::PermissionsExt::from_mode(0o600))
                .unwrap();
        }
        TlsFiles {
            ca: p("ca.pem"),
            server: p("server.pem"),
            server_key: p("server.key"),
            expired: p("expired.pem"),
            expired_key: p("expired.key"),
            other: p("other.pem"),
            other_key: p("other.key"),
            client: p("client.pem"),
            client_key: p("client.key"),
            enc_key: p("client.enc.key"),
            password: p("key.pass"),
            _dir: dir,
        }
    }

    fn pem_certs(path: &Path) -> Vec<CertificateDer<'static>> {
        let data = std::fs::read(path).unwrap();
        CertificateDer::pem_slice_iter(&data)
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    }

    fn pem_key(path: &Path) -> PrivateKeyDer<'static> {
        let data = std::fs::read(path).unwrap();
        PrivateKeyDer::from_pem_slice(&data).unwrap()
    }

    fn serve_tls(
        n: usize,
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        client_cas: Option<Vec<CertificateDer<'static>>>,
        handle: impl FnMut(&str, &[u8]) -> (u16, Vec<u8>) + Send + 'static,
    ) -> (u16, thread::JoinHandle<()>) {
        serve_tls_with(
            rustls::crypto::aws_lc_rs::default_provider(),
            rustls::DEFAULT_VERSIONS,
            n,
            certs,
            key,
            client_cas,
            handle,
        )
    }

    /// As [`serve_tls`], with the server's own provider (its key exchange groups) and versions.
    fn serve_tls_with(
        provider: rustls::crypto::CryptoProvider,
        versions: &[&'static rustls::SupportedProtocolVersion],
        n: usize,
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        client_cas: Option<Vec<CertificateDer<'static>>>,
        mut handle: impl FnMut(&str, &[u8]) -> (u16, Vec<u8>) + Send + 'static,
    ) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let builder = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .unwrap();
        let cfg = if let Some(cas) = client_cas {
            let mut roots = rustls::RootCertStore::empty();
            for c in cas {
                roots.add(c).unwrap();
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
                .build()
                .unwrap();
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .unwrap()
        } else {
            builder
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap()
        };
        let cfg = Arc::new(cfg);
        let h = thread::spawn(move || {
            for _ in 0..n {
                let Ok((tcp, _)) = listener.accept() else {
                    return;
                };
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
                let conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
                let mut s = rustls::StreamOwned::new(conn, tcp);
                let buf = read_request(&mut s);
                let text = std::str::from_utf8(&buf).unwrap_or("");
                let line = text.lines().next().unwrap_or("").to_string();
                let body = extract_body(&buf);
                let (status, payload) = handle(&line, &body);
                let rsp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = s.write_all(rsp.as_bytes());
                let _ = s.write_all(&payload);
                let _ = s.flush();
            }
        });
        (port, h)
    }

    fn tls_opts(files: &TlsFiles) -> TlsOptions {
        TlsOptions {
            ca_path: Some(files.ca.clone()),
            ..TlsOptions::default()
        }
    }

    #[test]
    fn trusted_https_health_succeeds_and_untrusted_or_expired_are_refused() {
        let files = mint_tls();
        let (port, h) = serve_tls(
            1,
            pem_certs(&files.server),
            pem_key(&files.server_key),
            None,
            |_, _| (200, b"OK".to_vec()),
        );
        let url = format!("https://127.0.0.1:{port}/v1/sign");
        let client =
            HttpRemoteSigner::with_tls(&url, DEFAULT_TIMEOUT, 0, None, &tls_opts(&files)).unwrap();
        client.health().unwrap();
        h.join().unwrap();

        let (port, h) = serve_tls(
            1,
            pem_certs(&files.other),
            pem_key(&files.other_key),
            None,
            |_, _| (200, b"OK".to_vec()),
        );
        let url = format!("https://127.0.0.1:{port}/v1/sign");
        let err = HttpRemoteSigner::with_tls(&url, DEFAULT_TIMEOUT, 0, None, &tls_opts(&files))
            .unwrap()
            .health()
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "remote signer protocol error: invalid peer certificate: UnknownIssuer"
        );
        let _ = h.join();

        let (port, h) = serve_tls(
            1,
            pem_certs(&files.expired),
            pem_key(&files.expired_key),
            None,
            |_, _| (200, b"OK".to_vec()),
        );
        let url = format!("https://127.0.0.1:{port}/v1/sign");
        let err = HttpRemoteSigner::with_tls(&url, DEFAULT_TIMEOUT, 0, None, &tls_opts(&files))
            .unwrap()
            .health()
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid peer certificate: certificate expired"),
            "{err}"
        );
        let _ = h.join();
    }

    /// True when `r` is a refusal whose message is exactly `msg` (the TLS alert or certificate
    /// error), not just any protocol refusal.
    fn refused_with(r: Result<(), Refusal>, msg: &str) -> bool {
        matches!(r, Err(Refusal::Protocol(ref m)) if m == msg)
    }

    /// A server that offers only `groups` and `versions`, like an older signer service.
    fn health_with(
        policy: Policy,
        groups: &[rustls::NamedGroup],
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Result<(), Refusal> {
        let files = mint_tls();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider
            .kx_groups
            .push(rustls::crypto::aws_lc_rs::kx_group::MLKEM1024);
        provider.kx_groups.retain(|g| groups.contains(&g.name()));
        let (port, h) = serve_tls_with(
            provider,
            versions,
            1,
            pem_certs(&files.server),
            pem_key(&files.server_key),
            None,
            |_, _| (200, b"OK".to_vec()),
        );
        let url = format!("https://127.0.0.1:{port}/v1/sign");
        let r = HttpRemoteSigner::with_tls(
            &url,
            DEFAULT_TIMEOUT,
            0,
            None,
            &TlsOptions {
                policy,
                ..tls_opts(&files)
            },
        )
        .unwrap()
        .health();
        let _ = h.join();
        r
    }

    /// `--signer.tls.policy`: the default client still reaches a
    /// classical-only or TLS 1.2-only signer (silently, which is why the strict modes exist);
    /// `Tls13` refuses a TLS 1.2-only one; `PqOnly` refuses one without `X25519MLKEM768` instead of
    /// falling back to X25519, and still reaches a hybrid-capable one.
    #[test]
    fn the_remote_signer_client_applies_its_tls_policy() {
        use rustls::{version::TLS12, version::TLS13, NamedGroup as G};
        let all = [G::X25519MLKEM768, G::X25519, G::secp256r1, G::secp384r1];
        let both: &[&rustls::SupportedProtocolVersion] = &[&TLS13, &TLS12];
        assert!(health_with(Policy::Compatible, &all, both).is_ok());
        assert!(health_with(Policy::Compatible, &[G::X25519], both).is_ok());
        assert!(health_with(Policy::Compatible, &all, &[&TLS12]).is_ok());
        assert!(health_with(Policy::Tls13, &all, both).is_ok());
        assert!(refused_with(
            health_with(Policy::Tls13, &all, &[&TLS12]),
            "received fatal alert: ProtocolVersion"
        ));
        assert!(health_with(Policy::PqOnly, &all, both).is_ok());
        assert!(
            refused_with(
                health_with(Policy::PqOnly, &[G::X25519, G::secp256r1], both),
                "received fatal alert: HandshakeFailure"
            ),
            "pq-only must not fall back to a classical group"
        );
        assert!(refused_with(
            health_with(Policy::PqOnly, &all, &[&TLS12]),
            "received fatal alert: ProtocolVersion"
        ));
    }

    /// `--signer.tls.policy mlkem1024`: the client negotiates `MLKEM1024` with a signer that offers it
    /// and refuses one that only has the default groups, hybrid or classical.
    #[test]
    fn the_remote_signer_client_with_mlkem1024_refuses_a_signer_without_it() {
        use rustls::{version::TLS13, NamedGroup as G};
        let all = [G::X25519MLKEM768, G::X25519, G::secp256r1, G::secp384r1];
        assert!(health_with(Policy::Mlkem1024, &[G::MLKEM1024], &[&TLS13]).is_ok());
        for offered in [&[G::X25519MLKEM768][..], &all[..]] {
            assert!(
                refused_with(
                    health_with(Policy::Mlkem1024, offered, &[&TLS13]),
                    "received fatal alert: HandshakeFailure"
                ),
                "{offered:?}"
            );
        }
    }

    /// `--signer.tls.policy mlkem1024` warns when the client is built, so a signer that is down or has
    /// no `MLKEM1024` (no handshake ever completes) still leaves the warn, and a second client of
    /// the same process does not warn again; the other policies do not warn.
    #[test]
    fn the_remote_signer_client_with_mlkem1024_warns_once_at_start_up_without_a_handshake() {
        let build = |policy| {
            crate::logged_by(|| {
                let tls = TlsOptions {
                    policy,
                    ..TlsOptions::default()
                };
                HttpRemoteSigner::with_tls(
                    "https://127.0.0.1:1",
                    Duration::from_millis(10),
                    0,
                    None,
                    &tls,
                )
                .unwrap();
            })
        };
        for policy in [Policy::Compatible, Policy::Tls13, Policy::PqOnly] {
            let log = build(policy);
            assert!(!log.contains("MLKEM1024"), "{policy:?}: {log}");
        }
        let first = build(Policy::Mlkem1024);
        assert!(first.contains("WARN"), "{first}");
        assert!(first.contains("configured with MLKEM1024 alone"), "{first}");
        assert!(first.contains("remote signer"), "{first}");
        let second = build(Policy::Mlkem1024);
        let both = format!("{first}{second}");
        assert_eq!(
            both.matches("configured with MLKEM1024 alone").count(),
            1,
            "{both}"
        );
    }

    /// `--signer.tls-ca` is the only trust root, so a server certificate signed
    /// by a different CA is refused (the existing untrusted case in
    /// `trusted_https_health_succeeds_and_untrusted_or_expired_are_refused`).
    #[test]
    fn a_custom_ca_refuses_a_server_cert_signed_by_a_different_ca() {
        let files = mint_tls();
        let only_ca = TlsOptions {
            ca_path: Some(files.ca.clone()),
            ..TlsOptions::default()
        };
        let roots = trust_roots(&only_ca).unwrap();
        assert_eq!(roots.len(), 1, "the CA file is the only root");
        assert_ne!(
            roots.len(),
            webpki_roots::TLS_SERVER_ROOTS.len(),
            "public roots must not be loaded with --signer.tls-ca"
        );
        assert_eq!(
            trust_roots(&TlsOptions::default()).unwrap().len(),
            webpki_roots::TLS_SERVER_ROOTS.len()
        );

        let (port, h) = serve_tls(
            1,
            pem_certs(&files.other),
            pem_key(&files.other_key),
            None,
            |_, _| (200, b"OK".to_vec()),
        );
        let url = format!("https://127.0.0.1:{port}/v1/sign");
        let err = HttpRemoteSigner::with_tls(&url, DEFAULT_TIMEOUT, 0, None, &only_ca)
            .unwrap()
            .health()
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "remote signer protocol error: invalid peer certificate: UnknownIssuer"
        );
        let _ = h.join();
    }

    #[test]
    fn client_certificate_is_required_when_the_server_asks() {
        let files = mint_tls();
        let (port, h) = serve_tls(
            1,
            pem_certs(&files.server),
            pem_key(&files.server_key),
            Some(pem_certs(&files.ca)),
            |_, _| (200, b"OK".to_vec()),
        );
        let url = format!("https://127.0.0.1:{port}/v1/sign");
        let err = HttpRemoteSigner::with_tls(&url, DEFAULT_TIMEOUT, 0, None, &tls_opts(&files))
            .unwrap()
            .health()
            .unwrap_err();
        assert!(!matches!(err, Refusal::Http(200)), "{err}");
        let _ = h.join();

        let (port, h) = serve_tls(
            1,
            pem_certs(&files.server),
            pem_key(&files.server_key),
            Some(pem_certs(&files.ca)),
            |_, _| (200, b"OK".to_vec()),
        );
        let url = format!("https://127.0.0.1:{port}/v1/sign");
        let opts = TlsOptions {
            ca_path: Some(files.ca.clone()),
            cert_path: Some(files.client.clone()),
            key_path: Some(files.client_key.clone()),
            ..TlsOptions::default()
        };
        HttpRemoteSigner::with_tls(&url, DEFAULT_TIMEOUT, 0, None, &opts)
            .unwrap()
            .health()
            .unwrap();
        h.join().unwrap();
    }

    #[test]
    fn a_client_key_wider_than_0600_is_refused() {
        let files = mint_tls();
        std::fs::set_permissions(
            &files.client_key,
            std::os::unix::fs::PermissionsExt::from_mode(0o644),
        )
        .unwrap();
        let opts = TlsOptions {
            ca_path: Some(files.ca.clone()),
            cert_path: Some(files.client.clone()),
            key_path: Some(files.client_key.clone()),
            ..TlsOptions::default()
        };
        let err = HttpRemoteSigner::with_tls(
            "https://127.0.0.1:1/v1/sign",
            DEFAULT_TIMEOUT,
            0,
            None,
            &opts,
        )
        .unwrap_err();
        assert!(err.contains("wider than 0600"), "{err}");
    }

    #[test]
    fn password_file_contents_are_never_in_errors_or_debug() {
        let files = mint_tls();
        const SECRET: &str = "super-secret-pass-w0rd";
        let opts = TlsOptions {
            ca_path: Some(files.ca.clone()),
            cert_path: Some(files.client.clone()),
            key_path: Some(files.enc_key.clone()),
            key_password_path: Some(files.password.clone()),
            allow_http: false,
            token_path: None,
            policy: Policy::default(),
        };
        let err = HttpRemoteSigner::with_tls(
            "https://127.0.0.1:1/v1/sign",
            DEFAULT_TIMEOUT,
            0,
            None,
            &opts,
        )
        .unwrap_err();
        assert!(!err.contains(SECRET), "{err}");
        assert!(
            err.contains("encrypted") || err.contains("unencrypted"),
            "{err}"
        );
        let shown = format!("{opts:?}");
        assert!(!shown.contains(SECRET), "{shown}");
    }

    fn serve_keys(body: &str) -> (String, thread::JoinHandle<()>) {
        let payload = body.as_bytes().to_vec();
        let (url, _, h) = serve_http(1, move |line, _| {
            assert!(line.starts_with("GET /v1/publicKeys "), "{line}");
            (200, payload.clone())
        });
        (url, h)
    }

    #[test]
    fn accounts_present_missing_duplicate_malformed_unsupported_and_bounded() {
        let want: Address = "0x0000000000000000000000000000000000000001"
            .parse()
            .unwrap();
        let other: Address = "0x0000000000000000000000000000000000000002"
            .parse()
            .unwrap();

        let (url, h) = serve_keys(r#"["0x0000000000000000000000000000000000000001"]"#);
        let c = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, Some(want)).unwrap();
        assert_eq!(c.verify_holder().unwrap(), want);
        h.join().unwrap();

        let (url, h) = serve_keys(&format!("[\"{other}\"]"));
        let c = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, Some(want)).unwrap();
        let err = c.verify_holder().unwrap_err();
        assert!(format!("{err}").contains("does not hold"), "{err}");
        h.join().unwrap();

        let (url, h) = serve_keys(
            r#"["0x0000000000000000000000000000000000000001","0x0000000000000000000000000000000000000001"]"#,
        );
        let c = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, Some(want)).unwrap();
        let err = c.verify_holder().unwrap_err();
        assert!(format!("{err}").contains("2 times"), "{err}");
        h.join().unwrap();

        let (url, h) = serve_keys(r#"["0xzz"]"#);
        let c = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, Some(want)).unwrap();
        let err = c.accounts().unwrap_err();
        assert!(format!("{err}").contains("hex"), "{err}");
        h.join().unwrap();

        let (url, h) = serve_keys(r#"[{"algorithm":2,"publicKey":"0x11"}]"#);
        let c = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, Some(want)).unwrap();
        let err = c.accounts().unwrap_err();
        assert!(format!("{err}").contains("unsupported"), "{err}");
        h.join().unwrap();

        let many = format!(
            "[{}]",
            (0..=MAX_PUBLIC_KEYS)
                .map(|i| format!("\"0x{:040x}\"", i + 1))
                .collect::<Vec<_>>()
                .join(",")
        );
        let (url, h) = serve_keys(&many);
        let c = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, Some(want)).unwrap();
        let err = c.accounts().unwrap_err();
        assert!(format!("{err}").contains("larger than"), "{err}");
        h.join().unwrap();
    }

    /// Public-key forms: 64-byte raw, 65-byte 0x04 and 33-byte 0x02/0x03 map to the same address
    /// as the k256 parser did; the hybrid 0x06/0x07 form, a bad tag and an off-curve point are refused.
    #[test]
    fn public_key_forms_match_the_k256_parser() {
        for i in 1u8..=16 {
            let sk = k256::ecdsa::SigningKey::from_slice(&[i; 32]).unwrap();
            let un = sk.verifying_key().to_encoded_point(false);
            let co = sk.verifying_key().to_encoded_point(true);
            let want = Address::from_slice(&keccak256(&un.as_bytes()[1..])[12..]);
            assert_eq!(address_from_secp(&un.as_bytes()[1..]).unwrap(), want);
            assert_eq!(address_from_secp(un.as_bytes()).unwrap(), want);
            assert_eq!(address_from_secp(co.as_bytes()).unwrap(), want);
            let mut hybrid = un.as_bytes().to_vec();
            hybrid[0] = if hybrid[64] & 1 == 1 { 0x07 } else { 0x06 };
            assert!(k256::ecdsa::VerifyingKey::from_sec1_bytes(&hybrid).is_err());
            assert!(address_from_secp(&hybrid).is_err());
            let mut tag = co.as_bytes().to_vec();
            tag[0] = 0x04;
            assert!(address_from_secp(&tag).is_err());
        }
        let mut off = vec![0x04];
        off.extend_from_slice(&[1u8; 64]);
        assert!(k256::ecdsa::VerifyingKey::from_sec1_bytes(&off).is_err());
        assert!(address_from_secp(&off).is_err());
        assert!(address_from_secp(&off[1..]).is_err());
    }

    #[test]
    fn accounts_map_secp256k1_pubkeys_and_objects() {
        let local = LocalSigner::generate().unwrap();
        let pk = local.public_key();
        let body = format!(r#"{{"keys":[{{"algorithm":1,"publicKey":"{pk}"}}]}}"#);
        let (url, h) = serve_keys(&body);
        let c = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, Some(local.address())).unwrap();
        assert_eq!(c.verify_holder().unwrap(), local.address());
        h.join().unwrap();
    }

    /// a list of exactly `MAX_PUBLIC_KEYS` is accepted; a bare 64- or 65-byte public key
    /// string maps to its address; an `address` object gives that address and a bad one is refused.
    #[test]
    fn key_lists_take_the_cap_public_key_strings_and_address_objects() {
        let exactly = format!(
            "[{}]",
            (1..=MAX_PUBLIC_KEYS)
                .map(|i| format!("\"0x{i:040x}\""))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert_eq!(
            parse_public_keys(exactly.as_bytes()).map(|v| v.len()).ok(),
            Some(MAX_PUBLIC_KEYS)
        );
        let local = LocalSigner::generate().unwrap();
        let pk = local.public_key();
        assert_eq!(parse_key_text(&format!("{pk}")).ok(), Some(local.address()));
        let uncompressed = format!("0x04{}", &format!("{pk}")[2..]);
        assert_eq!(parse_key_text(&uncompressed).ok(), Some(local.address()));
        let a: Address = "0x0000000000000000000000000000000000000002"
            .parse()
            .unwrap();
        let obj = serde_json::json!({ "address": format!("{a}") });
        assert_eq!(parse_key_item(&obj).ok(), Some(a));
        assert!(parse_key_item(&serde_json::json!({ "address": "0x12" })).is_err());
    }

    /// TLS and certificate failures are protocol errors; a timeout before the body is a
    /// timeout, after it ambiguous; a dropped connection before the body is transient.
    #[test]
    fn io_errors_are_classified() {
        use std::io::{Error, ErrorKind};
        let proto = |e: PostError| matches!(e, PostError::Protocol(_));
        assert!(proto(tls_io(
            Error::new(ErrorKind::InvalidData, "x"),
            false
        )));
        for m in [
            "bad certificate",
            "Certificate expired",
            "peer is incompatible",
        ] {
            assert!(proto(tls_io(Error::other(m), false)), "{m}");
        }
        assert!(matches!(
            tls_io(Error::other("reset"), false),
            PostError::Transient(_)
        ));
        let after = |k: ErrorKind, started: bool| io_after_start(Error::from(k), started);
        assert!(matches!(
            after(ErrorKind::TimedOut, true),
            PostError::Ambiguous(_)
        ));
        assert!(matches!(
            after(ErrorKind::TimedOut, false),
            PostError::Timeout
        ));
        assert!(matches!(
            after(ErrorKind::WouldBlock, false),
            PostError::Timeout
        ));
        assert!(matches!(
            after(ErrorKind::ConnectionReset, true),
            PostError::Ambiguous(_)
        ));
        assert!(matches!(
            after(ErrorKind::ConnectionReset, false),
            PostError::Transient(_)
        ));
    }

    fn serve_raw(reply: Vec<u8>) -> (SocketAddr, thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let req = read_request(&mut s);
            let _ = s.write_all(&reply);
            req
        });
        (addr, h)
    }

    /// a GET names the non-default port in `Host` and carries no body headers.
    #[test]
    fn a_get_names_the_port_and_carries_no_body_headers() {
        let (addr, h) = serve_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK".to_vec(),
        );
        let url = format!("http://{addr}/v1/sign");
        HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, None)
            .unwrap()
            .health()
            .unwrap();
        let req = String::from_utf8(h.join().unwrap()).unwrap();
        assert!(req.starts_with("GET /upcheck HTTP/1.1\r\n"), "{req}");
        assert!(req.contains(&format!("\r\nHost: {addr}\r\n")), "{req}");
        assert!(!req.to_ascii_lowercase().contains("content-"), "{req}");
    }

    /// a reply of exactly 1 MiB is read; one byte more is a protocol error.
    #[test]
    fn a_reply_of_one_mib_is_read_and_one_byte_more_is_refused() {
        const MIB: usize = 1_048_576;
        for (total, ok) in [(MIB, true), (MIB + 1, false)] {
            let head = |n: usize| {
                format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n")
            };
            let mut n = total - head(total).len();
            n = total - head(n).len();
            let mut reply = head(n).into_bytes();
            reply.resize(total, b'x');
            let (addr, h) = serve_raw(reply);
            let url = format!("http://{addr}/v1/sign");
            let r = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, None)
                .unwrap()
                .health();
            if ok {
                r.unwrap();
            } else {
                assert!(
                    matches!(r, Err(Refusal::Protocol(ref m)) if m.contains("1 MiB")),
                    "{r:?}"
                );
            }
            h.join().unwrap();
        }
    }

    /// `health` and `accounts` wait `retry_wait` before a retry and not after the last
    /// attempt: with no retries a refused connection returns at once; with one retry a signer
    /// that comes up 30 ms later answers the second attempt, made after the 100 ms wait.
    #[test]
    fn health_and_accounts_wait_before_a_retry_and_not_after_the_last() {
        for accounts in [false, true] {
            let dead = TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            let url = format!("http://{dead}/v1/sign");
            let call = |c: &HttpRemoteSigner| {
                if accounts {
                    c.accounts().map(|_| ())
                } else {
                    c.health()
                }
            };
            let c = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, None).unwrap();
            let t = Instant::now();
            let r = call(&c);
            assert!(matches!(r, Err(Refusal::Transient { .. })), "{r:?}");
            assert!(t.elapsed() < Duration::from_millis(80), "{:?}", t.elapsed());

            let h = thread::spawn(move || {
                thread::sleep(Duration::from_millis(30));
                let l = TcpListener::bind(dead).unwrap();
                let (mut s, _) = l.accept().unwrap();
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                read_request(&mut s);
                let body = if accounts { "[]" } else { "OK" };
                let rsp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(rsp.as_bytes());
            });
            let c = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 1, None).unwrap();
            let r = call(&c);
            assert!(r.is_ok(), "accounts={accounts}: {r:?}");
            h.join().unwrap();
        }
    }

    fn pq_req(domain: Domain, fence: u64) -> PqSignRequest {
        PqSignRequest {
            domain,
            message: xone_primitives::hybrid_message(domain, 1, ML_DSA_65, b"payload").into(),
            fence: FencingToken(fence),
        }
    }

    fn pq_reply(algorithm: u16, domain: Domain, digest: B256, len: usize) -> Vec<u8> {
        serde_json::to_vec(&SignResponse {
            version: ENVELOPE_VERSION,
            algorithm,
            domain: domain.tag().to_string(),
            digest,
            signature: vec![5; len].into(),
        })
        .unwrap()
    }

    /// The ML-DSA-65 envelope carries `M'` and its digest; the answer must echo algorithm 2, the
    /// domain and the digest, and carry exactly 3,309 bytes. A stale fence is typed.
    #[test]
    fn an_ml_dsa_reply_is_checked_for_algorithm_domain_digest_and_length() {
        let req = pq_req(Domain::VoteV2, 4);
        let d = keccak256(&req.message);
        let replies: Vec<(u16, Vec<u8>)> = vec![
            (200, pq_reply(ML_DSA_65, Domain::VoteV2, d, ML_DSA_65_SIG)),
            (200, pq_reply(1, Domain::VoteV2, d, ML_DSA_65_SIG)),
            (
                200,
                pq_reply(ML_DSA_65, Domain::TimeoutV2, d, ML_DSA_65_SIG),
            ),
            (
                200,
                pq_reply(ML_DSA_65, Domain::VoteV2, B256::ZERO, ML_DSA_65_SIG),
            ),
            (
                200,
                pq_reply(ML_DSA_65, Domain::VoteV2, d, ML_DSA_65_SIG - 1),
            ),
            (200, pq_reply(ML_DSA_65, Domain::VoteV2, d, 65)),
            (
                409,
                br#"{"error":"stale_fence","presented":4,"current":9}"#.to_vec(),
            ),
        ];
        let n = replies.len();
        let mut queue = replies.into_iter();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let (url, h) = serve_n(n, move |body| {
            seen2.lock().unwrap().push(body.to_vec());
            queue.next().unwrap()
        });
        let client = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, None).unwrap();
        assert_eq!(client.sign_pq(&req).unwrap().len(), ML_DSA_65_SIG);
        for why in ["algorithm", "domain", "digest", "bytes", "bytes"] {
            let e = client.sign_pq(&req).unwrap_err();
            assert!(
                matches!(e, Refusal::Protocol(ref s) if s.contains(why)),
                "{why}: {e}"
            );
        }
        assert_eq!(
            client.sign_pq(&req).unwrap_err(),
            Refusal::StaleFence {
                presented: FencingToken(4),
                current: FencingToken(9)
            }
        );
        h.join().unwrap();
        let env: Envelope = serde_json::from_slice(&seen.lock().unwrap()[0]).unwrap();
        assert_eq!((env.algorithm, env.digest, env.fence), (ML_DSA_65, d, 4));
        assert_eq!(env.message.as_ref(), Some(&req.message));
        assert_eq!(env.domain, Domain::VoteV2.tag());
    }

    /// A classical envelope carries no `message` field: the wire of a secp256k1 request is as before.
    #[test]
    fn a_classical_envelope_has_no_message_field() {
        let local = LocalSigner::generate().unwrap();
        let (request, sig) = req(&local, 1);
        let body = ok_body(&request, &sig);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let (url, h) = serve_n(1, move |b| {
            seen2.lock().unwrap().push(b.to_vec());
            (200, body.clone())
        });
        HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, None)
            .unwrap()
            .sign(&request)
            .unwrap();
        h.join().unwrap();
        let v: serde_json::Value = serde_json::from_slice(&seen.lock().unwrap()[0]).unwrap();
        assert!(v.get("message").is_none(), "{v}");
        assert_eq!(v["algorithm"], 1);
    }

    /// A request whose `M'` is not of its domain, or that names a domain with no ML-DSA-65 role,
    /// is refused before any connection (nothing listens at the URL).
    #[test]
    fn an_ml_dsa_request_for_another_domain_never_leaves_the_client() {
        let client =
            HttpRemoteSigner::new("http://127.0.0.1:9/v1/sign", DEFAULT_TIMEOUT, 0, None).unwrap();
        let mut swapped = pq_req(Domain::VoteV2, 1);
        swapped.domain = Domain::TimeoutV2;
        let mut short = pq_req(Domain::SealV2, 1);
        short.message = short.message.slice(..10);
        for r in [
            swapped,
            pq_req(Domain::SignTx, 1),
            pq_req(Domain::SealV1, 1),
            short,
        ] {
            let e = client.sign_pq(&r).unwrap_err();
            assert!(matches!(e, Refusal::Protocol(_)), "{e}");
        }
        assert!(pq_digest(Domain::VoteV2, &[0; MAX_PQ_MESSAGE + 1]).is_err());
    }

    /// A timeout after an ML-DSA-65 request was written is not retried.
    #[test]
    fn an_ml_dsa_timeout_is_not_retried() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/v1/sign");
        let h = thread::spawn(move || {
            let _c = listener.accept();
            thread::sleep(Duration::from_millis(400));
            // a second connection would be a retry
            listener.set_nonblocking(true).unwrap();
            listener.accept().is_ok()
        });
        let client = HttpRemoteSigner::new(&url, Duration::from_millis(50), 3, None).unwrap();
        assert_eq!(
            client.sign_pq(&pq_req(Domain::SealV2, 1)).unwrap_err(),
            Refusal::Timeout
        );
        assert!(!h.join().unwrap(), "the request was retried");
    }

    /// The role-key list takes one ML-DSA-65 key per V2 domain; a 404 is a signer without PQ keys.
    #[test]
    fn pq_key_lists_are_strict_and_a_404_means_none() {
        let pk = |b: u8| format!("0x{}", hex::encode(vec![b; ML_DSA_65_PK]));
        let item = |alg: u16, d: Domain, k: &str| {
            format!(
                r#"{{"algorithm":{alg},"domain":"{}","publicKey":"{k}"}}"#,
                d.tag()
            )
        };
        let ok = format!(
            "[{},{}]",
            item(2, Domain::VoteV2, &pk(1)),
            item(2, Domain::SealV2, &pk(2))
        );
        let keys = parse_pq_public_keys(ok.as_bytes()).unwrap();
        assert_eq!(
            keys.iter().map(|(d, k)| (*d, k[0])).collect::<Vec<_>>(),
            [(Domain::VoteV2, 1), (Domain::SealV2, 2)]
        );
        let four = format!(
            "[{0},{1},{2},{0}]",
            item(2, Domain::VoteV2, &pk(1)),
            item(2, Domain::TimeoutV2, &pk(1)),
            item(2, Domain::SealV2, &pk(1))
        );
        for bad in [
            format!("[{}]", item(1, Domain::VoteV2, &pk(1))),
            format!("[{}]", item(2, Domain::SignTx, &pk(1))),
            format!("[{}]", item(2, Domain::VoteV2, "0x0102")),
            format!("[{0},{0}]", item(2, Domain::VoteV2, &pk(1))),
            four,
            r#"[{"algorithm":2,"domain":"xone/vote-v2","publicKey":"0x01","extra":1}]"#.to_string(),
            "{}".to_string(),
        ] {
            assert!(
                matches!(
                    parse_pq_public_keys(bad.as_bytes()),
                    Err(Refusal::Protocol(_))
                ),
                "{bad}"
            );
        }
        let (url, seen, h) =
            serve_http(2, move |line, _| match line.contains(PQ_PUBLIC_KEYS_PATH) {
                true => (404, b"{}".to_vec()),
                false => (500, Vec::new()),
            });
        let client = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, None).unwrap();
        assert_eq!(client.pq_public_keys().unwrap(), []);
        assert!(client.accounts().is_err());
        h.join().unwrap();
        assert!(seen.lock().unwrap()[0].starts_with("GET /v1/pqPublicKeys "));
    }
}
