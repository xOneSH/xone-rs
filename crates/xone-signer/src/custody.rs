//! Reference custody service: the server side of the remote-signer envelope
//! (`docs/ops/remote-signer.md`) over a pluggable [`KeyBackend`].
//!
//! The backend only turns a 32-byte digest into a raw 64-byte `r || s` (any `s`; PKCS#11
//! `CKM_ECDSA` and a KMS give that). Low-S and the recovery id are done here, in software, and
//! checked against the backend's address before a signature leaves the process.
//!
//! The service ratchets and persists the fence token per key (file and directory fsynced
//! before the key is used). A fence more than [`MAX_FENCE_AHEAD_MS`] ahead of the service
//! clock is refused, so one request cannot lock later holders out. The wire carries no height
//! or round, so the anti-equivocation record (ADR-010) stays in the node's safety unit; the
//! service cannot re-derive it.
//!
//! Callers are authenticated: by default the service listens on a Unix socket created 0600 in
//! a directory only its owner can enter, and a loopback TCP listener requires a bearer token
//! ([`crate::token::BearerToken`]). Only the domains a producing node sends
//! ([`ALLOWED_DOMAINS`]) are signed; `xone/tx-*`, authorization and p2p domains are refused.
//! The domain is a label, not part of what is signed (the signature must verify over the node's
//! digest), so any allowed domain signs any digest, `xone/sign-tx` included. Authentication is
//! the control: whoever reaches the socket, holds the token or holds a client certificate can
//! sign any transaction.
//!
//! With a [`PqKeyBackend`] ([`Custody::with_pq`]) the service also signs the ML-DSA-65 half of a
//! hybrid V2 vote, timeout or seal (algorithm 2, `crate::remote::PqSignRequest`). Only those three
//! domains, only an `M'` of the named domain ([`crate::remote::pq_digest`]), and the same fence
//! ratchet as a classical request: a holder with a stale fence gets neither signature.
//!
//! Plain TCP is for loopback. With a server certificate and a client CA ([`tls_server_config`])
//! the listener speaks TLS and every caller must present a certificate signed by that CA (mTLS).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy_primitives::{hex, Address, B256};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use secp256k1::ecdsa::Signature as Secp256k1Sig;
use serde::Deserialize;
use xone_primitives::{ecrecover, AlgorithmId, CryptoError, Domain, Signature};

use crate::remote::{
    domain_from_tag, pq_digest, ENVELOPE_VERSION, HEALTH_PATH, ML_DSA_65, ML_DSA_65_SIG,
    PQ_DOMAINS, PQ_PUBLIC_KEYS_PATH, PUBLIC_KEYS_PATH,
};
use crate::token::BearerToken;

#[cfg(feature = "aws-kms")]
pub mod aws_kms;
#[cfg(feature = "gcp-kms")]
pub mod gcp_kms;
#[cfg(any(feature = "aws-kms", feature = "gcp-kms"))]
mod kms_common;
#[cfg(feature = "pkcs11")]
pub mod pkcs11;

/// Domains the service signs: the ones a producing node sends through `--signer.remote`.
/// Transaction (`xone/tx-*`), EIP-7702 authorization and p2p (`rlpx`, `discv4`, `enr-v4`)
/// domains are refused with HTTP 403.
pub const ALLOWED_DOMAINS: &[Domain] = &[
    Domain::SealV1,
    Domain::ValidatorV1,
    Domain::SealV2,
    Domain::VoteV2,
    Domain::TimeoutV2,
    Domain::SignTx,
];

/// Furthest a fence may be ahead of the service clock, in milliseconds (10 minutes). The node
/// uses wall-clock milliseconds at start as its fence.
pub const MAX_FENCE_AHEAD_MS: u64 = 10 * 60 * 1000;

/// Connections served at once; one more gets HTTP 503 and is closed.
pub const MAX_CONNECTIONS: usize = 32;

/// Whole-request deadline: a slow sender cannot hold a connection longer than this.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(5);

/// After the over-cap 503, the most of the request read and discarded before the close, so
/// the close does not reset the connection and cut the answer off. Bounded by size and time,
/// so a client that stalls or sends a large body holds its rejection thread at most this long.
const BUSY_DRAIN_BYTES: usize = 16 * 1024;
const BUSY_DRAIN_TIME: Duration = Duration::from_millis(100);

/// Over-cap connections answered 503 at once, each on its own short-lived thread and none
/// holding a connection slot. With all of them busy, one more over-cap connection is closed
/// at once without an answer, so the accept loop never waits on a rejection.
const MAX_REJECTING: usize = 4;

/// A key that signs digests without revealing itself.
pub trait KeyBackend: Send + Sync {
    /// The XDC address of the key this backend signs with.
    fn address(&self) -> Address;
    /// Raw `r || s` over `digest`; `s` may be high.
    fn sign_rs(&self, digest: &B256) -> Result<[u8; 64], CryptoError>;
}

/// The ML-DSA-65 role keys of a validator, behind the service. The trait carries no key bytes out.
pub trait PqKeyBackend: Send + Sync {
    /// The encoded ML-DSA-65 public key of the role that signs `domain` (one of
    /// [`crate::remote::PQ_DOMAINS`]), or `None` when this backend holds no key for it.
    fn public_key(&self, domain: Domain) -> Option<alloy_primitives::Bytes>;
    /// ML-DSA-65 over `message` (the hybrid `M'`) with the role key of `domain`.
    fn sign(&self, domain: Domain, message: &[u8]) -> Result<Vec<u8>, CryptoError>;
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

/// Software key for tests and development only (`xone-custody --software-key-file`): a hex
/// secp256k1 key in a 0600 file. It is refused for the public mainnets (XDC 50, Ethereum 1).
pub struct SoftKey(crate::LocalSigner);

impl SoftKey {
    pub fn open(path: &std::path::Path, chain_id: u64) -> Result<Self, String> {
        if matches!(chain_id, 50 | 1) {
            return Err(format!(
                "software keys are refused on chain id {chain_id}; use a hardware backend"
            ));
        }
        let data = crate::secure_file::read_secret_file(path, 4096)
            .map_err(|e| format!("cannot read software key file: {e}"))?;
        let (k, _) = crate::keystore_dir::parse_hex_key(&data).map_err(|e| e.to_string())?;
        crate::LocalSigner::from_key_bytes(&k)
            .map(Self)
            .map_err(|e| e.to_string())
    }
}

impl KeyBackend for SoftKey {
    fn address(&self) -> Address {
        self.0.address()
    }
    fn sign_rs(&self, digest: &B256) -> Result<[u8; 64], CryptoError> {
        use xone_primitives::{Domain, Signer};
        let s = self.0.sign(Domain::VoteV2, digest)?;
        let mut rs = [0u8; 64];
        rs.copy_from_slice(&s.bytes[..64]);
        Ok(rs)
    }
}

/// Server config under `policy` that refuses any client without a certificate chaining to
/// `client_ca`. `Policy::Compatible` is TLS 1.2 and 1.3 with every group; `PqOnly` serves TLS 1.3
/// with `X25519MLKEM768` only and refuses a client without it at the handshake. `Mlkem1024` logs
/// one warn here, when the first custody listener config of the process is built.
pub fn tls_server_config(
    cert: &std::path::Path,
    key: &std::path::Path,
    client_ca: &std::path::Path,
    policy: crate::remote::Policy,
) -> Result<Arc<ServerConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    for c in crate::remote::load_certs(client_ca)? {
        roots
            .add(c)
            .map_err(|e| format!("cannot trust client CA: {e}"))?;
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|e| format!("client CA is not usable: {e}"))?;
    let cfg = xone_tls::server_builder(policy)
        .map_err(|e| format!("unsupported TLS versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            crate::remote::load_certs(cert)?,
            crate::remote::load_key(key, None)?,
        )
        .map(Arc::new)
        .map_err(|e| format!("server certificate is not usable: {e}"))?;
    // At start-up, not at the first session: a listener no client reaches still warns.
    warn_stand_alone_once!("custody listener", policy);
    Ok(cfg)
}

#[derive(Deserialize)]
struct Envelope {
    version: u8,
    algorithm: u16,
    domain: String,
    digest: B256,
    fence: u64,
    /// ML-DSA-65 only: the hybrid `M'` whose keccak256 is `digest`.
    #[serde(default)]
    message: Option<alloy_primitives::Bytes>,
}

fn wall_clock_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// One key, one fence file, one lock.
pub struct Custody<B> {
    backend: B,
    fence_path: PathBuf,
    highest: Mutex<u64>,
    token: Option<BearerToken>,
    now_ms: fn() -> u64,
    tls_refusals: xone_tls::Refusals,
    pq: Option<Box<dyn PqKeyBackend>>,
}

impl<B: KeyBackend> Custody<B> {
    /// Open the fence state in `state_dir` (created 0700 if missing). No token: every caller
    /// that can reach the listener is trusted, which is only safe on the 0600 Unix socket.
    pub fn open(backend: B, state_dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        Self::open_with(backend, state_dir, None, wall_clock_ms)
    }

    /// Same as [`Self::open`], requiring `token` on every request except `/upcheck`.
    pub fn open_with_token(
        backend: B,
        state_dir: impl Into<PathBuf>,
        token: Option<BearerToken>,
    ) -> std::io::Result<Self> {
        Self::open_with(backend, state_dir, token, wall_clock_ms)
    }

    fn open_with(
        backend: B,
        state_dir: impl Into<PathBuf>,
        token: Option<BearerToken>,
        now_ms: fn() -> u64,
    ) -> std::io::Result<Self> {
        let dir: PathBuf = state_dir.into();
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        let fence_path = fence_file(&dir, backend.address());
        let highest: u64 = match fs::read_to_string(&fence_path) {
            Ok(s) => s.trim().parse().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "fence file is not a number",
                )
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        if highest > now_ms().saturating_add(MAX_FENCE_AHEAD_MS) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "fence file {} holds {highest}, more than {} minutes ahead of this clock: check the clock, or stop every node using this key and reset the file",
                    fence_path.display(),
                    MAX_FENCE_AHEAD_MS / 60_000
                ),
            ));
        }
        Ok(Self {
            backend,
            fence_path,
            highest: Mutex::new(highest),
            token,
            now_ms,
            tls_refusals: xone_tls::Refusals::new(),
            pq: None,
        })
    }

    /// Also sign the ML-DSA-65 half of hybrid V2 votes, timeouts and seals with `pq`, under the
    /// same fence as the classical key.
    pub fn with_pq(mut self, pq: Box<dyn PqKeyBackend>) -> Self {
        self.pq = Some(pq);
        self
    }

    /// Persist `n` (file, then directory) so a restart cannot lower the fence.
    fn persist(&self, n: u64) -> std::io::Result<()> {
        write_fence(&self.fence_path, n)
    }

    /// Authenticate, then route one request. `/upcheck` needs no token.
    pub fn handle_request(&self, req: &Request) -> (u16, String) {
        if req.path != HEALTH_PATH {
            if let Some(t) = &self.token {
                let ok = req
                    .bearer
                    .as_deref()
                    .is_some_and(|b| t.matches(b.as_bytes()));
                if !ok {
                    return (401, err("unauthorized"));
                }
            }
        }
        self.handle(&req.method, &req.path, &req.body)
    }

    /// Route one already-authenticated request; returns the HTTP status and JSON or text body.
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
            ("GET", PQ_PUBLIC_KEYS_PATH) => match &self.pq {
                Some(pq) => {
                    let keys: Vec<String> = PQ_DOMAINS
                        .iter()
                        .filter_map(|d| {
                            pq.public_key(*d).map(|k| {
                                format!(
                                    r#"{{"algorithm":{ML_DSA_65},"domain":"{}","publicKey":"{}"}}"#,
                                    d.tag(),
                                    hex::encode_prefixed(&k)
                                )
                            })
                        })
                        .collect();
                    (200, format!("[{}]", keys.join(",")))
                }
                None => (404, err("not_found")),
            },
            ("POST", "/v1/sign") => self.sign(body),
            _ => (404, err("not_found")),
        }
    }

    fn sign(&self, body: &[u8]) -> (u16, String) {
        let Ok(env) = serde_json::from_slice::<Envelope>(body) else {
            return (400, err("bad_envelope"));
        };
        let pq = match (env.version, env.algorithm, &self.pq) {
            (ENVELOPE_VERSION, 1, _) => None,
            (ENVELOPE_VERSION, ML_DSA_65, Some(pq)) => Some(pq),
            _ => return (400, err("unsupported_version_or_algorithm")),
        };
        let Ok(domain) = domain_from_tag(&env.domain) else {
            return (400, err("unknown_domain"));
        };
        let allowed = match pq {
            Some(_) => PQ_DOMAINS.contains(&domain),
            None => ALLOWED_DOMAINS.contains(&domain),
        };
        if !allowed {
            return (403, err("domain_not_allowed"));
        }
        // An ML-DSA-65 request signs `M'`, which must be of this domain and hash to the digest; a
        // classical request carries no message.
        match (pq, &env.message) {
            (Some(_), Some(m)) if pq_digest(domain, m) == Ok(env.digest) => {}
            (None, None) => {}
            _ => return (400, err("bad_message")),
        }
        if env.fence > (self.now_ms)().saturating_add(MAX_FENCE_AHEAD_MS) {
            return (400, err("fence_too_far_ahead"));
        }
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
        if let (Some(pq), Some(m)) = (pq, &env.message) {
            return match pq.sign(domain, m) {
                Ok(s) if s.len() == ML_DSA_65_SIG => (
                    200,
                    format!(
                        r#"{{"version":{ENVELOPE_VERSION},"algorithm":{ML_DSA_65},"domain":"{}","digest":"{}","signature":"{}"}}"#,
                        domain.tag(),
                        env.digest,
                        hex::encode_prefixed(&s)
                    ),
                ),
                _ => (500, err("backend_failed")),
            };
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

/// Write `n` to `path` through a fresh 0600 temp file (a stale temp or a planted symlink there
/// is removed first, and `create_new` never follows one), fsync it, rename it over `path` and
/// fsync the directory.
fn write_fence(path: &Path, n: u64) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(n.to_string().as_bytes())?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    match path.parent() {
        Some(d) => File::open(d)?.sync_all(),
        None => Ok(()),
    }
}

/// Path of the fence file for `address` in `state_dir`.
pub fn fence_file(state_dir: &Path, address: Address) -> PathBuf {
    state_dir.join(format!("fence-{}", hex::encode(address)))
}

/// Startup check for the fence state of `address` in `state_dir` (created 0700). A missing
/// fence file is a first start or a lost state directory, and the two look the same: a lost
/// one would restart at fence 0 and let an old holder sign again. So it is refused unless
/// `init` (`--init-fence`) is set; then the file is written with fence 0 and the start is
/// logged. An existing file is left as it is.
pub fn check_fence_file(state_dir: &Path, address: Address, init: bool) -> std::io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(state_dir)?;
    let path = fence_file(state_dir, address);
    if fs::symlink_metadata(&path).is_ok() {
        return Ok(());
    }
    if !init {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "no fence file {}: if this is the first start of this key, pass --init-fence; if the state directory was lost, restore it (starting at fence 0 lets an old node sign again)",
                path.display()
            ),
        ));
    }
    write_fence(&path, 0)?;
    tracing::info!(file = %path.display(), "custody: fence file initialised at 0 (first start)");
    Ok(())
}

fn err(code: &str) -> String {
    format!(r#"{{"error":"{code}"}}"#)
}

/// A stream the service can serve: TCP or Unix.
pub trait Conn: Read + Write + Send + 'static {
    /// Set the read and/or write timeout; `None` leaves that one unchanged.
    fn set_timeouts(&self, read: Option<Duration>, write: Option<Duration>);
    /// Close the write half, so the peer sees the end of the answer; the default does nothing.
    fn shutdown_write(&self) {}
}

impl Conn for TcpStream {
    fn set_timeouts(&self, read: Option<Duration>, write: Option<Duration>) {
        if read.is_some() {
            let _ = self.set_read_timeout(read);
        }
        if write.is_some() {
            let _ = self.set_write_timeout(write);
        }
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}

impl Conn for UnixStream {
    fn set_timeouts(&self, read: Option<Duration>, write: Option<Duration>) {
        if read.is_some() {
            let _ = self.set_read_timeout(read);
        }
        if write.is_some() {
            let _ = self.set_write_timeout(write);
        }
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
}

/// Serve `custody` on a TCP `listener`. Returns only if the process is shutting down; accept
/// errors are logged and retried with backoff.
pub fn serve<B: KeyBackend + 'static>(
    custody: Arc<Custody<B>>,
    listener: TcpListener,
) -> std::io::Result<()> {
    serve_tls(custody, listener, None)
}

/// As [`serve`]; with `tls` every connection is TLS and needs a client certificate.
pub fn serve_tls<B: KeyBackend + 'static>(
    custody: Arc<Custody<B>>,
    listener: TcpListener,
    tls: Option<Arc<ServerConfig>>,
) -> std::io::Result<()> {
    accept_loop(custody, tls, || listener.accept().map(|(s, _)| s))
}

/// Serve `custody` on a Unix `listener` (see [`bind_unix`]).
pub fn serve_unix<B: KeyBackend + 'static>(
    custody: Arc<Custody<B>>,
    listener: UnixListener,
) -> std::io::Result<()> {
    accept_loop(custody, None, || listener.accept().map(|(s, _)| s))
}

/// Backoff after the `n`th consecutive accept error: 10 ms doubling, capped at 1 s.
fn accept_backoff(n: u32) -> Duration {
    Duration::from_millis(10u64.saturating_mul(1u64 << n.min(7)).min(1000))
}

fn accept_loop<B: KeyBackend + 'static, S: Conn>(
    custody: Arc<Custody<B>>,
    tls: Option<Arc<ServerConfig>>,
    mut accept: impl FnMut() -> std::io::Result<S>,
) -> std::io::Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    let rejecting = Arc::new(AtomicUsize::new(0));
    let mut errors = 0u32;
    loop {
        let s = match accept() {
            Ok(s) => {
                errors = 0;
                s
            }
            Err(e) => {
                // EMFILE, ENFILE, ECONNABORTED and the like: the listener is still good.
                tracing::warn!(error = %e, "custody: accept failed; retrying");
                std::thread::sleep(accept_backoff(errors));
                errors = errors.saturating_add(1);
                continue;
            }
        };
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            if tls.is_none() {
                if rejecting.fetch_add(1, Ordering::SeqCst) >= MAX_REJECTING {
                    rejecting.fetch_sub(1, Ordering::SeqCst);
                    tracing::warn!(
                        cap = MAX_CONNECTIONS,
                        "custody: connection cap reached and rejections busy; closing without an answer"
                    );
                    continue;
                }
                tracing::warn!(
                    cap = MAX_CONNECTIONS,
                    "custody: connection cap reached; answering 503"
                );
                // The rejection budget, not a connection slot: released when the thread ends,
                // or right here if it cannot start (the closure, and so the guard, is dropped).
                let budget = Slot(rejecting.clone());
                let _ = std::thread::Builder::new()
                    .name("custody-busy".into())
                    .spawn(move || {
                        let _budget = budget;
                        reject_busy(s);
                    });
            } else {
                // No HTTP is possible before a handshake: the caller sees the connection close.
                tracing::warn!(
                    cap = MAX_CONNECTIONS,
                    "custody: connection cap reached; closing the TLS connection without an answer"
                );
            }
            continue;
        }
        let (c, tls) = (custody.clone(), tls.clone());
        let slot = Slot(active.clone());
        let spawned = std::thread::Builder::new()
            .name("custody-conn".into())
            .spawn(move || {
                let _slot = slot;
                serve_conn(&c, s, tls);
            });
        if let Err(e) = spawned {
            tracing::warn!(error = %e, "custody: could not start a connection thread");
        }
    }
}

/// Answer an over-cap connection 503 in one write, close the write half, then drain a bounded
/// bit of the request so the close does not reset the connection.
fn reject_busy<S: Conn>(mut s: S) {
    s.set_timeouts(None, Some(Duration::from_millis(100)));
    if write_response(&mut s, 503, &err("busy")).is_ok() {
        s.shutdown_write();
        drain_briefly(&mut s);
    }
}

/// Releases one counted slot when dropped (also on a panic in the thread that holds it).
struct Slot(Arc<AtomicUsize>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn serve_conn<B: KeyBackend, S: Conn>(c: &Custody<B>, mut s: S, tls: Option<Arc<ServerConfig>>) {
    s.set_timeouts(Some(REQUEST_DEADLINE), Some(REQUEST_DEADLINE));
    let deadline = Instant::now() + REQUEST_DEADLINE;
    match tls {
        None => {
            let req = read_request_until(&mut s, deadline, |s, d| s.set_timeouts(Some(d), None));
            if let Some(req) = req {
                let (status, out) = c.handle_request(&req);
                let _ = write_response(&mut s, status, &out);
            }
        }
        Some(cfg) => {
            let Ok(conn) = ServerConnection::new(cfg) else {
                return;
            };
            // Every socket read and write of the TLS stream, the handshake included, goes
            // through `Deadlined`, so a client that trickles handshake bytes is cut at the
            // same whole-request deadline as a plain one.
            let mut st = StreamOwned::new(conn, Deadlined { inner: s, deadline });
            // the handshake first, so a refusal is logged with its TLS error
            while st.conn.is_handshaking() {
                if let Err(e) = st.conn.complete_io(&mut st.sock) {
                    // monotonic, not the fence's wall clock: a clock step must not silence the warn
                    c.tls_refusals
                        .report("custody listener", &e, xone_tls::monotonic_s());
                    return;
                }
            }
            static CLASSICAL: xone_tls::WarnOnce = xone_tls::WarnOnce::new(false);
            xone_tls::report("custody listener", &CLASSICAL, &st.conn);
            let req = read_request_until(&mut st, deadline, |_, _| {});
            if let Some(req) = req {
                let (status, out) = c.handle_request(&req);
                // the deadline bounds the request; the answer gets a fresh one
                st.sock.deadline = Instant::now() + REQUEST_DEADLINE;
                let _ = write_response(&mut st, status, &out);
            }
            st.conn.send_close_notify();
            let _ = st.flush();
        }
    }
}

/// A stream whose every read and write must finish before `deadline`: the time left is set as
/// the socket timeout before each call, and a call at or past the deadline fails `TimedOut`.
struct Deadlined<S> {
    inner: S,
    deadline: Instant,
}

impl<S: Conn> Deadlined<S> {
    fn left(&self) -> std::io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| std::io::ErrorKind::TimedOut.into())
    }
}

impl<S: Conn> Read for Deadlined<S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.left()?;
        self.inner.set_timeouts(Some(left), None);
        self.inner.read(buf)
    }
}

impl<S: Conn> Write for Deadlined<S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let left = self.left()?;
        self.inner.set_timeouts(None, Some(left));
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// The whole answer in one write, so a close right after it cannot cut it between pieces.
fn write_response(s: &mut impl Write, status: u16, out: &str) -> std::io::Result<()> {
    let msg = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
        out.len()
    );
    s.write_all(msg.as_bytes())?;
    s.flush()
}

/// Read and discard what the peer sent, up to [`BUSY_DRAIN_BYTES`] or [`BUSY_DRAIN_TIME`],
/// whichever comes first, or until it closes.
fn drain_briefly<S: Conn>(s: &mut S) {
    let deadline = Instant::now() + BUSY_DRAIN_TIME;
    let mut buf = [0u8; 4096];
    let mut left = BUSY_DRAIN_BYTES;
    while left > 0 {
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        s.set_timeouts(Some(deadline - now), None);
        let want = left.min(buf.len());
        match s.read(&mut buf[..want]) {
            Ok(0) | Err(_) => return,
            Ok(n) => left -= n,
        }
    }
}

/// Bind a Unix socket at `path`, mode 0600. The parent directory must be owned by this user
/// and closed to group and others (0700), so nobody else can reach the socket even in the
/// moment between `bind` and `chmod`. A stale socket at `path` is replaced; any other file
/// there is refused.
pub fn bind_unix(path: &Path) -> Result<UnixListener, String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("{}: socket path needs a directory", path.display()))?;
    let md = fs::metadata(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    let me = current_uid().map_err(|e| format!("current user: {e}"))?;
    if md.uid() != me {
        return Err(format!(
            "{}: socket directory is owned by uid {}, not this user",
            parent.display(),
            md.uid()
        ));
    }
    let mode = md.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "{}: socket directory mode {mode:o} lets other users in; use chmod 700",
            parent.display()
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(m) if std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()) => {
            fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        Ok(_) => {
            return Err(format!(
                "{}: exists and is not a socket; refusing to replace it",
                path.display()
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    let l = UnixListener::bind(path).map_err(|e| format!("{}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(l)
}

/// Effective uid of this process, read without `unsafe` (owner of `/proc/self`).
pub fn current_uid() -> std::io::Result<u32> {
    fs::metadata("/proc/self").map(|m| m.uid())
}

const MAX_REQUEST: usize = 16 * 1024;

/// One parsed request.
#[derive(Debug, Default)]
pub struct Request {
    pub method: String,
    pub path: String,
    /// Value of `Authorization: Bearer ...`, if present.
    pub bearer: Option<String>,
    pub body: Vec<u8>,
}

#[cfg(test)]
fn read_request(s: &mut impl Read) -> Option<Request> {
    read_request_until(s, Instant::now() + REQUEST_DEADLINE, |_, _| {})
}

/// Read one request of at most [`MAX_REQUEST`] bytes before `deadline`. `arm` sets the read
/// timeout to the time left before each read.
fn read_request_until<S: Read>(
    s: &mut S,
    deadline: Instant,
    arm: impl Fn(&S, Duration),
) -> Option<Request> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        if left.is_zero() {
            return None;
        }
        arm(s, left);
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
        let (method, path) = (first.next()?.to_string(), first.next()?.to_string());
        let mut len = 0usize;
        let mut bearer = None;
        for l in lines {
            let Some((k, v)) = l.split_once(':') else {
                continue;
            };
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                len = v.parse().ok()?;
            } else if k.eq_ignore_ascii_case("authorization") {
                bearer = v
                    .split_once(' ')
                    .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
                    .map(|(_, t)| t.trim().to_string());
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                return None; // chunked bodies are not accepted
            }
        }
        let end = head.checked_add(4)?.checked_add(len)?;
        if end > MAX_REQUEST {
            return None;
        }
        if buf.len() >= end {
            return Some(Request {
                method,
                path,
                bearer,
                body: buf[head + 4..end].to_vec(),
            });
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: a panic is the failure report
mod tests {
    use super::*;
    use crate::remote::{
        FencingToken, HttpRemoteSigner, PqSignRequest, RemoteSigner, SignRequest, DEFAULT_TIMEOUT,
    };
    use crate::LocalSigner;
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

    fn body(domain: Domain, digest: B256, fence: u64) -> String {
        format!(
            r#"{{"version":1,"algorithm":1,"domain":"{}","digest":"{}","fence":{fence}}}"#,
            domain.tag(),
            digest
        )
    }

    const NOW: u64 = 1_800_000_000_000;
    fn fixed_now() -> u64 {
        NOW
    }
    fn later_now() -> u64 {
        NOW + 3_600_000
    }

    fn custody(dir: &Path, token: Option<BearerToken>) -> Custody<Soft> {
        Custody::open_with(
            Soft(LocalSigner::from_dev_seed("sec-adv").unwrap(), false),
            dir,
            token,
            fixed_now,
        )
        .unwrap()
    }

    /// R-1 (Security adversarial case, now inverted): transaction, authorization and p2p
    /// domains are refused; every domain a producing node sends is signed.
    #[test]
    fn tx_and_p2p_domains_are_refused_and_node_domains_are_signed() {
        let dir = tempfile::tempdir().unwrap();
        let c = custody(dir.path(), None);
        for d in [
            Domain::TxLegacy,
            Domain::TxEip155,
            Domain::TxTyped,
            Domain::Eip7702Auth,
            Domain::Rlpx,
            Domain::Discv4,
            Domain::EnrV4,
            Domain::PersonalMessage,
            Domain::TypedData,
            Domain::SyncInfoV2,
        ] {
            let (st, out) = c.handle(
                "POST",
                "/v1/sign",
                body(d, B256::repeat_byte(0xab), 1).as_bytes(),
            );
            assert_eq!(
                (st, out.as_str()),
                (403, r#"{"error":"domain_not_allowed"}"#),
                "{d:?}"
            );
        }
        for d in ALLOWED_DOMAINS {
            let (st, out) = c.handle(
                "POST",
                "/v1/sign",
                body(*d, B256::repeat_byte(0xab), 1).as_bytes(),
            );
            assert_eq!(st, 200, "{d:?} {out}");
        }
    }

    /// R-1 (Security adversarial case, now inverted): a fence of u64::MAX, or anything more than
    /// MAX_FENCE_AHEAD_MS ahead of the clock, is refused and not persisted, so a later holder
    /// still signs, also after a restart.
    #[test]
    fn a_far_future_fence_is_refused_and_does_not_lock_out_later_callers() {
        let dir = tempfile::tempdir().unwrap();
        let c = custody(dir.path(), None);
        for f in [u64::MAX, NOW + MAX_FENCE_AHEAD_MS + 1] {
            let (st, out) = c.handle(
                "POST",
                "/v1/sign",
                body(Domain::VoteV2, B256::ZERO, f).as_bytes(),
            );
            assert_eq!(
                (st, out.as_str()),
                (400, r#"{"error":"fence_too_far_ahead"}"#)
            );
        }
        // exactly at the cap is accepted
        let edge = NOW + MAX_FENCE_AHEAD_MS;
        assert_eq!(
            c.handle(
                "POST",
                "/v1/sign",
                body(Domain::VoteV2, B256::ZERO, edge).as_bytes()
            )
            .0,
            200
        );
        drop(c);
        // a holder an hour later (fence = its wall clock) is not locked out after a restart
        let c = Custody::open_with(
            Soft(LocalSigner::from_dev_seed("sec-adv").unwrap(), false),
            dir.path(),
            None,
            later_now,
        )
        .unwrap();
        assert_eq!(
            c.handle(
                "POST",
                "/v1/sign",
                body(Domain::VoteV2, B256::ZERO, later_now()).as_bytes()
            )
            .0,
            200
        );
        assert_eq!(
            c.handle(
                "POST",
                "/v1/sign",
                body(Domain::VoteV2, B256::ZERO, edge).as_bytes()
            )
            .0,
            409
        );
    }

    /// A fence file already far ahead of the clock (left by an older build) stops the service at
    /// start with an operator message, instead of answering 409 to every holder.
    #[test]
    fn a_fence_file_far_ahead_of_the_clock_refuses_to_start() {
        let dir = tempfile::tempdir().unwrap();
        let key = LocalSigner::from_dev_seed("sec-adv").unwrap();
        let f = dir
            .path()
            .join(format!("fence-{}", hex::encode(key.address())));
        fs::write(&f, u64::MAX.to_string()).unwrap();
        let e = Custody::open_with(Soft(key, false), dir.path(), None, fixed_now)
            .err()
            .unwrap();
        assert!(e.to_string().contains("ahead of this clock"), "{e}");
    }

    /// the fence file is 0600 in a 0700 dir, a planted temp symlink is not followed, and a
    /// missing fence file (lost state dir) is refused unless the first start is explicit.
    #[test]
    fn fence_file_is_private_ignores_a_planted_symlink_and_a_missing_one_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("state");
        let addr = LocalSigner::from_dev_seed("sec-adv").unwrap().address();
        let e = check_fence_file(&dir, addr, false).unwrap_err();
        assert!(e.to_string().contains("--init-fence"), "{e}");
        check_fence_file(&dir, addr, true).unwrap();
        check_fence_file(&dir, addr, false).unwrap();
        let f = fence_file(&dir, addr);
        assert_eq!(fs::read_to_string(&f).unwrap(), "0");
        let victim = root.path().join("victim");
        fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(&victim, f.with_extension("tmp")).unwrap();
        let c = custody(&dir, None);
        let (st, _) = c.handle(
            "POST",
            "/v1/sign",
            body(Domain::VoteV2, B256::ZERO, NOW).as_bytes(),
        );
        assert_eq!(st, 200);
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        assert_eq!(fs::read_to_string(&f).unwrap(), NOW.to_string());
        let mode = |p: &Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&f), 0o600);
    }

    /// C-6 (Security adversarial case): a Content-Length near usize::MAX is refused, not a panic.
    #[test]
    fn huge_content_length_does_not_panic() {
        for len in [
            "18446744073709551615",
            "18446744073709551600",
            "99999999999999999999999",
        ] {
            let req =
                format!("POST /v1/sign HTTP/1.1\r\nContent-Length: {len}\r\n\r\n{{}}").into_bytes();
            let r = std::panic::catch_unwind(|| read_request(&mut std::io::Cursor::new(req)));
            assert!(r.is_ok(), "read_request panicked on Content-Length {len}");
            assert!(r.unwrap().is_none());
        }
        // a body above the 16 KiB cap is refused before it is read
        let req = format!(
            "POST /v1/sign HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            MAX_REQUEST
        )
        .into_bytes();
        assert!(read_request(&mut std::io::Cursor::new(req)).is_none());
        // chunked bodies are not accepted
        let req = b"POST /v1/sign HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec();
        assert!(read_request(&mut std::io::Cursor::new(req)).is_none());
    }

    /// C-7 (Security adversarial case, documented behaviour): the same fence signs two digests;
    /// the anti-equivocation record is the node's (ADR-010), not the service's.
    #[test]
    fn same_fence_two_digests_both_signed() {
        let dir = tempfile::tempdir().unwrap();
        let c = custody(dir.path(), None);
        for d in [B256::repeat_byte(1), B256::repeat_byte(2)] {
            assert_eq!(
                c.handle("POST", "/v1/sign", body(Domain::VoteV2, d, 7).as_bytes())
                    .0,
                200
            );
        }
    }

    fn token_file(dir: &Path, tok: &str) -> std::path::PathBuf {
        let p = dir.join("token");
        fs::write(&p, format!("{tok}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        p
    }

    fn raw(addr: std::net::SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    /// R-1: on TCP the token is required for keys and signing; `/upcheck` stays open; the real
    /// client sends the token from `--signer.token-file`.
    #[test]
    fn tcp_requires_the_bearer_token() {
        let dir = tempfile::tempdir().unwrap();
        let tok = "t0ken-".repeat(8);
        let key = LocalSigner::from_dev_seed("custody-tok").unwrap();
        let addr = key.address();
        let c = Arc::new(
            Custody::open_with_token(
                Soft(key, false),
                dir.path().join("state"),
                Some(BearerToken::from_bytes_for_test(tok.as_bytes())),
            )
            .unwrap(),
        );
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let sa = l.local_addr().unwrap();
        std::thread::spawn(move || serve(c, l));
        let b = body(Domain::VoteV2, B256::repeat_byte(3), 1);
        let post = |auth: &str| {
            raw(
                sa,
                &format!(
                    "POST /v1/sign HTTP/1.1\r\n{auth}Content-Length: {}\r\n\r\n{b}",
                    b.len()
                ),
            )
        };
        assert!(post("").starts_with("HTTP/1.1 401"));
        assert!(post("Authorization: Bearer wrong\r\n").starts_with("HTTP/1.1 401"));
        assert!(post(&format!("Authorization: Basic {tok}\r\n")).starts_with("HTTP/1.1 401"));
        assert!(post(&format!("Authorization: Bearer {tok}\r\n")).starts_with("HTTP/1.1 200"));
        assert!(raw(sa, "GET /v1/publicKeys HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 401"));
        assert!(raw(sa, "GET /upcheck HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 200"));
        // the real client: without the token it is refused, with it it signs
        let url = format!("http://{sa}/v1/sign");
        let no_tok = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, Some(addr)).unwrap();
        no_tok.health().unwrap();
        assert!(no_tok.verify_holder().is_err());
        let opts = crate::remote::TlsOptions {
            token_path: Some(token_file(dir.path(), &tok)),
            ..Default::default()
        };
        let client =
            HttpRemoteSigner::with_tls(&url, DEFAULT_TIMEOUT, 0, Some(addr), &opts).unwrap();
        assert!(!format!("{client:?}").contains(&tok));
        assert_eq!(client.verify_holder().unwrap(), addr);
        client
            .sign(&SignRequest {
                domain: Domain::VoteV2,
                digest: B256::repeat_byte(4),
                fence: FencingToken(2),
            })
            .unwrap();
    }

    /// R-1: the Unix socket is 0600 in a 0700 directory the service user owns; a wider directory
    /// or a non-socket file at the path is refused; the client signs over `unix:`.
    #[test]
    fn unix_socket_is_private_and_the_client_signs_over_it() {
        let dir = tempfile::tempdir().unwrap();
        let open = dir.path().join("open");
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(bind_unix(&open.join("s.sock"))
            .unwrap_err()
            .contains("chmod 700"));
        let key = LocalSigner::from_dev_seed("custody-unix").unwrap();
        let addr = key.address();
        let state = dir.path().join("state");
        let c = Arc::new(Custody::open(Soft(key, false), &state).unwrap());
        assert_eq!(
            fs::metadata(&state).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let file = state.join("not-a-socket");
        fs::write(&file, b"x").unwrap();
        assert!(bind_unix(&file).unwrap_err().contains("not a socket"));
        let sock = state.join("custody.sock");
        let l = bind_unix(&sock).unwrap();
        assert_eq!(
            fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(l);
        // a stale socket is replaced
        let l = bind_unix(&sock).unwrap();
        std::thread::spawn(move || serve_unix(c, l));
        let url = format!("unix:{}", sock.display());
        let client = HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, Some(addr)).unwrap();
        assert_eq!(client.url(), url);
        client.health().unwrap();
        assert_eq!(client.verify_holder().unwrap(), addr);
        client
            .sign(&SignRequest {
                domain: Domain::SealV2,
                digest: B256::repeat_byte(5),
                fence: FencingToken(1),
            })
            .unwrap();
        assert!(HttpRemoteSigner::new("unix:relative.sock", DEFAULT_TIMEOUT, 0, None).is_err());
    }

    /// R-2: accept errors are retried, not fatal; the next connection is still served.
    #[test]
    fn accept_errors_are_retried_and_the_service_keeps_serving() {
        let dir = tempfile::tempdir().unwrap();
        let c = Arc::new(custody(dir.path(), None));
        let (client, server) = UnixStream::pair().unwrap();
        let mut queue: Vec<std::io::Result<UnixStream>> = vec![
            Err(std::io::Error::from_raw_os_error(24)), // EMFILE
            Err(std::io::ErrorKind::ConnectionAborted.into()),
            Err(std::io::Error::from_raw_os_error(23)), // ENFILE
            Ok(server),
        ];
        queue.reverse();
        std::thread::spawn(move || {
            accept_loop(c, None, move || match queue.pop() {
                Some(r) => r,
                None => loop {
                    std::thread::park();
                },
            })
        });
        let mut client = client;
        client.write_all(b"GET /upcheck HTTP/1.1\r\n\r\n").unwrap();
        let mut out = String::new();
        client.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        assert_eq!(accept_backoff(0), Duration::from_millis(10));
        assert_eq!(accept_backoff(40), Duration::from_secs(1));
    }

    /// R-2: at most MAX_CONNECTIONS are served at once; one more is answered 503 at once, and
    /// slots come back when the holders go away.
    #[test]
    fn connections_are_capped_and_slots_come_back() {
        let dir = tempfile::tempdir().unwrap();
        let c = Arc::new(custody(dir.path(), None));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let sa = l.local_addr().unwrap();
        std::thread::spawn(move || serve(c, l));
        let idle: Vec<TcpStream> = (0..MAX_CONNECTIONS)
            .map(|_| TcpStream::connect(sa).unwrap())
            .collect();
        let t = Instant::now();
        let busy = raw(sa, "GET /upcheck HTTP/1.1\r\n\r\n");
        assert!(busy.starts_with("HTTP/1.1 503"), "{busy}");
        assert!(t.elapsed() < Duration::from_secs(2));
        drop(idle);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let out = raw(sa, "GET /upcheck HTTP/1.1\r\n\r\n");
            if out.starts_with("HTTP/1.1 200") {
                break;
            }
            assert!(Instant::now() < deadline, "slots did not come back: {out}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// R-2: the over-cap answer reads at most a bounded bit of the request before closing: a
    /// client that stalls mid-request, or sends a large body, still gets the whole 503 at once
    /// and cannot hold up the accept loop for the next caller.
    #[test]
    fn an_over_cap_client_that_stalls_or_floods_cannot_hold_the_accept_loop() {
        let dir = tempfile::tempdir().unwrap();
        let c = Arc::new(custody(dir.path(), None));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let sa = l.local_addr().unwrap();
        std::thread::spawn(move || serve(c, l));
        let _idle: Vec<TcpStream> = (0..MAX_CONNECTIONS)
            .map(|_| TcpStream::connect(sa).unwrap())
            .collect();
        let t = Instant::now();
        // stalls: half a request, never finished, never closed
        let mut stalled = TcpStream::connect(sa).unwrap();
        stalled
            .write_all(b"POST /sign HTTP/1.1\r\nContent-Length: 999\r\n\r\n{")
            .unwrap();
        stalled
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut out = String::new();
        let _ = stalled.read_to_string(&mut out);
        assert!(out.starts_with("HTTP/1.1 503"), "{out}");
        assert!(out.ends_with(&err("busy")), "{out}");
        // floods: a body far over the drain cap, written from another thread
        let flood = TcpStream::connect(sa).unwrap();
        let mut w = flood.try_clone().unwrap();
        let writer = std::thread::spawn(move || {
            let _ = w.write_all(b"POST /sign HTTP/1.1\r\nContent-Length: 4194304\r\n\r\n");
            let _ = w.write_all(&vec![b'x'; 4 << 20]);
        });
        drop(flood);
        // the next over-cap caller is still answered promptly
        let mut next = TcpStream::connect(sa).unwrap();
        next.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        next.write_all(b"GET /upcheck HTTP/1.1\r\n\r\n").unwrap();
        let mut busy = String::new();
        let _ = next.read_to_string(&mut busy);
        assert!(busy.starts_with("HTTP/1.1 503"), "{busy}");
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        writer.join().unwrap();
    }

    /// An over-cap client that sends half a request and then neither finishes nor closes.
    fn stalled_client(sa: std::net::SocketAddr) -> TcpStream {
        let mut s = TcpStream::connect(sa).unwrap();
        let _ = s.write_all(b"POST /sign HTTP/1.1\r\nContent-Length: 999\r\n\r\n{");
        // macOS refuses this (EINVAL) once the server has reset the connection; a read then
        // returns at once anyway
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        s
    }

    /// GET /upcheck until it is served 200 or `within` has passed; true if it was served.
    fn served_within(sa: std::net::SocketAddr, within: Duration) -> bool {
        let t = Instant::now();
        while t.elapsed() < within {
            let mut s = TcpStream::connect(sa).unwrap();
            let _ = s.set_read_timeout(Some(within));
            let _ = s.write_all(b"GET /upcheck HTTP/1.1\r\n\r\n");
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            if out.starts_with("HTTP/1.1 200") && t.elapsed() < within {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    /// R-2: rejecting over-cap clients does not hold up the accept loop: a slot freed while
    /// stalled clients are being rejected serves the next healthy request at once, not after
    /// one drain deadline per stalled client.
    #[test]
    fn a_freed_slot_is_served_while_stalled_rejections_drain() {
        let dir = tempfile::tempdir().unwrap();
        let c = Arc::new(custody(dir.path(), None));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let sa = l.local_addr().unwrap();
        std::thread::spawn(move || serve(c, l));
        let mut idle: Vec<TcpStream> = (0..MAX_CONNECTIONS)
            .map(|_| TcpStream::connect(sa).unwrap())
            .collect();
        // let the server take every slot before the over-cap clients arrive
        std::thread::sleep(Duration::from_millis(50));
        let mut stalled: Vec<TcpStream> = (0..8).map(|_| stalled_client(sa)).collect();
        // the first one is being rejected now
        let mut first = String::new();
        let _ = stalled[0].read_to_string(&mut first);
        assert!(first.starts_with("HTTP/1.1 503"), "{first}");
        std::thread::sleep(Duration::from_millis(20));
        drop(idle.pop());
        // 8 stalled rejections in a row on the accept loop would take 8 x BUSY_DRAIN_TIME
        assert!(
            served_within(sa, BUSY_DRAIN_TIME * 3),
            "a freed slot sat idle behind stalled rejections"
        );
    }

    /// R-2: with every rejection thread busy, further over-cap connections are closed at once
    /// without an answer, and the accept loop keeps accepting.
    #[test]
    fn a_full_rejection_budget_closes_extra_connections_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let c = Arc::new(custody(dir.path(), None));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let sa = l.local_addr().unwrap();
        std::thread::spawn(move || serve(c, l));
        let mut idle: Vec<TcpStream> = (0..MAX_CONNECTIONS)
            .map(|_| TcpStream::connect(sa).unwrap())
            .collect();
        std::thread::sleep(Duration::from_millis(50));
        let t = Instant::now();
        let n = MAX_REJECTING * 4;
        let mut stalled: Vec<TcpStream> = (0..n).map(|_| stalled_client(sa)).collect();
        let (mut answered, mut closed) = (0, 0);
        // every client stays open, so each answered one is drained for the full deadline
        for s in &mut stalled {
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            if out.starts_with("HTTP/1.1 503") {
                answered += 1;
            } else {
                assert!(out.is_empty(), "{out}");
                closed += 1;
            }
        }
        assert!(
            answered >= 1 && closed >= 1,
            "{answered} answered, {closed} closed"
        );
        // one at a time on the accept loop this would take n x BUSY_DRAIN_TIME
        assert!(
            t.elapsed() < BUSY_DRAIN_TIME * 4,
            "{n} over-cap connections took {:?}",
            t.elapsed()
        );
        drop(idle.pop());
        assert!(served_within(sa, Duration::from_secs(2)));
    }

    /// R-2: a sender that never finishes its request is cut at the whole-request deadline,
    /// even if it trickles a byte at a time.
    #[test]
    fn a_slow_sender_is_cut_at_the_request_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let c = Arc::new(custody(dir.path(), None));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let sa = l.local_addr().unwrap();
        std::thread::spawn(move || serve(c, l));
        let mut s = TcpStream::connect(sa).unwrap();
        let t = Instant::now();
        let mut closed = false;
        while t.elapsed() < REQUEST_DEADLINE + Duration::from_secs(3) {
            if s.write_all(b"X").is_err() {
                closed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        assert!(closed, "slow sender was not cut");
        assert!(t.elapsed() >= REQUEST_DEADLINE - Duration::from_millis(100));
    }

    fn openssl(args: &[&str]) {
        let o = std::process::Command::new("openssl")
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }

    /// CA with a server and a client cert, and a second CA with its own client cert.
    fn mint(dir: &std::path::Path) -> impl Fn(&str) -> String + '_ {
        let p = move |n: &str| dir.join(n).to_str().unwrap().to_string();
        std::fs::write(dir.join("san.cnf"), "subjectAltName=IP:127.0.0.1\n").unwrap();
        let ec = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
        ];
        for (ca, leaves) in [("ca", vec!["server", "client"]), ("bad", vec!["badclient"])] {
            let (cakey, capem) = (p(&format!("{ca}.key")), p(&format!("{ca}.pem")));
            let mut a = vec![
                "req", "-x509", "-keyout", &cakey, "-out", &capem, "-days", "2",
            ];
            a.extend(ec);
            a.extend(["-subj", "/CN=ca"]);
            openssl(&a);
            for l in leaves {
                let (key, csr, pem) = (
                    p(&format!("{l}.key")),
                    p(&format!("{l}.csr")),
                    p(&format!("{l}.pem")),
                );
                let mut a = vec!["req", "-keyout", &key, "-out", &csr, "-subj", "/CN=leaf"];
                a.extend(ec);
                openssl(&a);
                openssl(&[
                    "x509",
                    "-req",
                    "-in",
                    &csr,
                    "-CA",
                    &capem,
                    "-CAkey",
                    &cakey,
                    "-CAcreateserial",
                    "-out",
                    &pem,
                    "-days",
                    "2",
                    "-extfile",
                    &p("san.cnf"),
                ]);
                std::fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                    .unwrap();
            }
        }
        p
    }

    #[test]
    fn mtls_round_trip_and_uncertified_or_wrong_ca_clients_are_refused() {
        use crate::remote::{Refusal, TlsOptions};
        let dir = tempfile::tempdir().unwrap();
        let p = mint(dir.path());
        let key = LocalSigner::from_dev_seed("custody-tls").unwrap();
        let addr = key.address();
        let st = tempfile::tempdir().unwrap();
        let c = Arc::new(Custody::open(Soft(key, false), st.path()).unwrap());
        let cfg = tls_server_config(
            p("server.pem").as_ref(),
            p("server.key").as_ref(),
            p("ca.pem").as_ref(),
            crate::remote::Policy::default(),
        )
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}/v1/sign", l.local_addr().unwrap());
        std::thread::spawn(move || serve_tls(c, l, Some(cfg)));
        let client = |ca: &str, cert: Option<(&str, &str)>| {
            HttpRemoteSigner::with_tls(
                &url,
                DEFAULT_TIMEOUT,
                0,
                Some(addr),
                &TlsOptions {
                    ca_path: Some(p(ca).into()),
                    cert_path: cert.map(|c| p(c.0).into()),
                    key_path: cert.map(|c| p(c.1).into()),
                    ..TlsOptions::default()
                },
            )
            .unwrap()
        };
        let ok = client("ca.pem", Some(("client.pem", "client.key")));
        ok.health().unwrap();
        assert_eq!(ok.verify_holder().unwrap(), addr);
        ok.sign(&SignRequest {
            domain: Domain::VoteV2,
            digest: B256::repeat_byte(3),
            fence: FencingToken(1),
        })
        .unwrap();
        let none = client("ca.pem", None).health();
        assert!(
            none.is_err() && !matches!(none, Err(Refusal::Http(200))),
            "{none:?}"
        );
        // client cert from another CA: the service refuses it
        let wrong = client("ca.pem", Some(("badclient.pem", "badclient.key")));
        assert!(wrong.health().is_err());
        // client trusts the wrong CA: it refuses the service
        assert!(client("bad.pem", Some(("client.pem", "client.key")))
            .health()
            .is_err());
    }

    /// The group and version a handshake negotiated, or its error.
    type Negotiated = Result<(rustls::NamedGroup, rustls::ProtocolVersion), String>;

    /// What a raw mTLS client negotiates with the custody listener under `server`: the group and
    /// version, or the handshake error. `client` narrows the client's groups and versions.
    fn custody_handshake(
        server: crate::remote::Policy,
        client_groups: &[rustls::NamedGroup],
        client_versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Negotiated {
        custody_handshake_on(server, client_groups, client_versions).0
    }

    /// [`custody_handshake`], with the listener's own custody, to read its refusal log.
    fn custody_handshake_on(
        server: crate::remote::Policy,
        client_groups: &[rustls::NamedGroup],
        client_versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> (Negotiated, Arc<Custody<Soft>>) {
        let dir = tempfile::tempdir().unwrap();
        let p = mint(dir.path());
        let key = LocalSigner::from_dev_seed("custody-tls-policy").unwrap();
        let st = tempfile::tempdir().unwrap();
        let c = Arc::new(Custody::open(Soft(key, false), st.path()).unwrap());
        let cfg = tls_server_config(
            p("server.pem").as_ref(),
            p("server.key").as_ref(),
            p("ca.pem").as_ref(),
            server,
        )
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let sa = l.local_addr().unwrap();
        let served = Arc::clone(&c);
        std::thread::spawn(move || serve_tls(served, l, Some(cfg)));
        let mut roots = rustls::RootCertStore::empty();
        for c in crate::remote::load_certs(p("ca.pem").as_ref()).unwrap() {
            roots.add(c).unwrap();
        }
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider
            .kx_groups
            .push(rustls::crypto::aws_lc_rs::kx_group::MLKEM1024);
        provider
            .kx_groups
            .retain(|g| client_groups.contains(&g.name()));
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(client_versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                crate::remote::load_certs(p("client.pem").as_ref()).unwrap(),
                crate::remote::load_key(p("client.key").as_ref(), None).unwrap(),
            )
            .unwrap();
        let mut conn = rustls::ClientConnection::new(
            Arc::new(cfg),
            rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap(),
        )
        .unwrap();
        let mut tcp = TcpStream::connect(sa).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        while conn.is_handshaking() {
            if let Err(e) = conn.complete_io(&mut tcp) {
                return (Err(e.to_string()), c);
            }
        }
        let got = (
            conn.negotiated_key_exchange_group().unwrap().name(),
            conn.protocol_version().unwrap(),
        );
        (Ok(got), c)
    }

    /// The listener's policy picks what a client can negotiate. The default still serves a
    /// classical-only client (X25519) and a TLS 1.2 one; `Tls13` drops TLS 1.2; `PqOnly` refuses
    /// every client without `X25519MLKEM768`.
    #[test]
    fn the_custody_listener_applies_its_tls_policy() {
        use crate::remote::Policy;
        use rustls::{version::TLS12, version::TLS13, NamedGroup as G, ProtocolVersion as V};
        let all = [G::X25519MLKEM768, G::X25519, G::secp256r1, G::secp384r1];
        let classical = [G::X25519];
        let both = [&TLS13, &TLS12];
        assert_eq!(
            custody_handshake(Policy::Compatible, &all, &both),
            Ok((G::X25519MLKEM768, V::TLSv1_3))
        );
        assert_eq!(
            custody_handshake(Policy::Compatible, &classical, &both),
            Ok((G::X25519, V::TLSv1_3)),
            "the default falls back to X25519 for a classical-only client"
        );
        assert_eq!(
            custody_handshake(Policy::Compatible, &all, &[&TLS12]).map(|r| r.1),
            Ok(V::TLSv1_2)
        );
        // the listener refused with this TLS alert, not a connect, timeout or certificate error
        let refused = |r: &Result<_, String>, alert: &str| {
            r.as_ref()
                .err()
                .and_then(|e| e.strip_prefix("received fatal alert: "))
                == Some(alert)
        };
        // this listener's own log counts its refusal; the server thread logs right after it
        // writes the alert
        let logged = |c: &Custody<Soft>| {
            (0..100).any(|_| {
                let n = c.tls_refusals.count();
                if n == 0 {
                    std::thread::sleep(Duration::from_millis(20));
                }
                n == 1
            })
        };
        let (r, c) = custody_handshake_on(Policy::Tls13, &all, &[&TLS12]);
        assert!(refused(&r, "ProtocolVersion"), "{r:?}");
        assert!(logged(&c), "the listener logs the refused handshake");
        assert_eq!(
            custody_handshake(Policy::Tls13, &classical, &both),
            Ok((G::X25519, V::TLSv1_3))
        );
        assert_eq!(
            custody_handshake(Policy::PqOnly, &all, &both),
            Ok((G::X25519MLKEM768, V::TLSv1_3))
        );
        let (r, c) = custody_handshake_on(Policy::PqOnly, &classical, &both);
        assert!(
            refused(&r, "HandshakeFailure"),
            "pq-only refuses a client without the hybrid group: {r:?}"
        );
        assert!(logged(&c));
        let (r, c) = custody_handshake_on(Policy::PqOnly, &all, &[&TLS12]);
        assert!(refused(&r, "ProtocolVersion"), "{r:?}");
        assert!(logged(&c));
    }

    /// `--tls-policy mlkem1024`: the listener negotiates `MLKEM1024` with a client that offers it and
    /// refuses a classical-only client and the default client (hybrid plus classical groups).
    #[test]
    fn the_custody_mlkem1024_listener_negotiates_it_and_refuses_the_rest() {
        use crate::remote::Policy;
        use rustls::{version::TLS13, NamedGroup as G, ProtocolVersion as V};
        let all = [G::X25519MLKEM768, G::X25519, G::secp256r1, G::secp384r1];
        assert_eq!(
            custody_handshake(Policy::Mlkem1024, &[G::MLKEM1024], &[&TLS13]),
            Ok((G::MLKEM1024, V::TLSv1_3))
        );
        for offered in [&[G::X25519][..], &all[..]] {
            let r = custody_handshake(Policy::Mlkem1024, offered, &[&TLS13]);
            assert_eq!(
                r.as_ref().err().map(String::as_str),
                Some("received fatal alert: HandshakeFailure"),
                "{offered:?}: {r:?}"
            );
        }
    }

    const STAND_ALONE_WARN: &str = "configured with MLKEM1024 alone";

    /// What building one custody listener config under `policy` logs.
    fn custody_build_log(dir: &Path, policy: crate::remote::Policy) -> String {
        let p = |n: &str| dir.join(n);
        crate::logged_by(|| {
            tls_server_config(&p("server.pem"), &p("server.key"), &p("ca.pem"), policy).unwrap();
        })
    }

    /// What building one remote-signer client under `policy` logs.
    fn remote_build_log(policy: crate::remote::Policy) -> String {
        crate::logged_by(|| {
            let tls = crate::remote::TlsOptions {
                policy,
                ..Default::default()
            };
            crate::remote::client_config(&tls).unwrap();
        })
    }

    /// `--tls-policy mlkem1024` warns when the listener config is built, before any client connects,
    /// and a second listener of the same process does not warn again; the other policies do not
    /// warn.
    #[test]
    fn the_custody_mlkem1024_listener_warns_once_at_start_up_without_a_handshake() {
        use crate::remote::Policy;
        let dir = tempfile::tempdir().unwrap();
        let _ = mint(dir.path());
        for policy in [Policy::Compatible, Policy::Tls13, Policy::PqOnly] {
            let log = custody_build_log(dir.path(), policy);
            assert!(!log.contains("MLKEM1024"), "{policy:?}: {log}");
        }
        let first = custody_build_log(dir.path(), Policy::Mlkem1024);
        assert!(first.contains("WARN"), "{first}");
        assert!(first.contains(STAND_ALONE_WARN), "{first}");
        assert!(first.contains("custody listener"), "{first}");
        let second = custody_build_log(dir.path(), Policy::Mlkem1024);
        let both = format!("{first}{second}");
        assert_eq!(both.matches(STAND_ALONE_WARN).count(), 1, "{both}");
    }

    /// Each endpoint kind has its own stand-alone latch: a custody listener and a remote-signer
    /// client in one process warn once each, whichever is built first, and building more of
    /// either kind adds no warn. Each order runs on a thread of its own, so it starts with fresh
    /// latches.
    #[test]
    fn one_kinds_mlkem1024_warn_does_not_suppress_the_others() {
        use crate::remote::Policy::Mlkem1024;
        for custody_first in [true, false] {
            std::thread::spawn(move || {
                let dir = tempfile::tempdir().unwrap();
                let _ = mint(dir.path());
                let custody = || custody_build_log(dir.path(), Mlkem1024);
                let remote = || remote_build_log(Mlkem1024);
                let log = if custody_first {
                    [custody(), remote(), custody(), remote()].concat()
                } else {
                    [remote(), custody(), remote(), custody()].concat()
                };
                let kind = |name: &str| {
                    log.lines()
                        .filter(|l| l.contains(STAND_ALONE_WARN) && l.contains(name))
                        .count()
                };
                assert_eq!(
                    kind("custody listener"),
                    1,
                    "custody first {custody_first}: {log}"
                );
                assert_eq!(
                    kind("remote signer"),
                    1,
                    "custody first {custody_first}: {log}"
                );
            })
            .join()
            .unwrap();
        }
    }

    #[test]
    fn software_key_is_refused_on_mainnets() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("k");
        std::fs::write(&f, "11".repeat(32)).unwrap();
        std::fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        assert!(SoftKey::open(&f, 50).is_err() && SoftKey::open(&f, 1).is_err());
        assert!(SoftKey::open(&f, 51).is_ok());
    }

    /// T-1: TLS clients that open a connection and trickle handshake bytes are cut at the
    /// whole-request deadline (the handshake counts), and every slot comes back: with all
    /// MAX_CONNECTIONS slots taken by tricklers, a real mTLS client signs once they are cut.
    #[test]
    fn a_trickling_tls_handshake_is_cut_at_the_deadline_and_frees_its_slot() {
        use crate::remote::TlsOptions;
        let dir = tempfile::tempdir().unwrap();
        let p = mint(dir.path());
        let key = LocalSigner::from_dev_seed("custody-tls-slow").unwrap();
        let addr = key.address();
        let st = tempfile::tempdir().unwrap();
        let c = Arc::new(Custody::open(Soft(key, false), st.path()).unwrap());
        let cfg = tls_server_config(
            p("server.pem").as_ref(),
            p("server.key").as_ref(),
            p("ca.pem").as_ref(),
            crate::remote::Policy::default(),
        )
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let sa = l.local_addr().unwrap();
        std::thread::spawn(move || serve_tls(c, l, Some(cfg)));
        // the first bytes of a TLS 1.2 ClientHello record, then one byte at a time
        let hello: &[u8] = &[
            0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03,
        ];
        let t = Instant::now();
        let handles: Vec<_> = (0..MAX_CONNECTIONS)
            .map(|_| {
                let mut s = TcpStream::connect(sa).unwrap();
                std::thread::spawn(move || {
                    s.set_read_timeout(Some(Duration::from_millis(200)))
                        .unwrap();
                    let mut buf = [0u8; 256];
                    for i in 0.. {
                        let b = hello.get(i).copied().unwrap_or(0);
                        if s.write_all(&[b]).is_err() {
                            return Instant::now();
                        }
                        match s.read(&mut buf) {
                            Ok(0) => return Instant::now(),
                            Err(e)
                                if e.kind() != std::io::ErrorKind::WouldBlock
                                    && e.kind() != std::io::ErrorKind::TimedOut =>
                            {
                                return Instant::now()
                            }
                            _ => {}
                        }
                        std::thread::sleep(Duration::from_millis(300));
                        if t.elapsed() > REQUEST_DEADLINE * 4 {
                            panic!("trickling handshake was not cut");
                        }
                    }
                    unreachable!()
                })
            })
            .collect();
        for h in handles {
            let cut = h.join().unwrap().duration_since(t);
            assert!(
                cut >= REQUEST_DEADLINE - Duration::from_millis(500)
                    && cut < REQUEST_DEADLINE + Duration::from_secs(3),
                "cut after {cut:?}"
            );
        }
        let client = HttpRemoteSigner::with_tls(
            &format!("https://{sa}/v1/sign"),
            DEFAULT_TIMEOUT,
            0,
            Some(addr),
            &TlsOptions {
                ca_path: Some(p("ca.pem").into()),
                cert_path: Some(p("client.pem").into()),
                key_path: Some(p("client.key").into()),
                ..TlsOptions::default()
            },
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match client.sign(&SignRequest {
                domain: Domain::VoteV2,
                digest: B256::repeat_byte(6),
                fence: FencingToken(1),
            }) {
                Ok(_) => break,
                Err(e) => assert!(Instant::now() < deadline, "slots did not come back: {e}"),
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// A stand-in ML-DSA-65 backend: the signature is keccak256 of the message repeated to 3,309
    /// bytes, so a test sees which bytes were signed. It holds no seal key. Real ML-DSA-65 over
    /// this envelope is checked in xone-consensus (`tests/pq_remote_signer.rs`).
    struct FakePq;
    impl PqKeyBackend for FakePq {
        fn public_key(&self, domain: Domain) -> Option<alloy_primitives::Bytes> {
            let b = 7 + u8::from(domain == Domain::TimeoutV2);
            (domain != Domain::SealV2).then(|| vec![b; crate::remote::ML_DSA_65_PK].into())
        }
        fn sign(&self, _: Domain, m: &[u8]) -> Result<Vec<u8>, CryptoError> {
            let h = alloy_primitives::keccak256(m);
            Ok(h.iter().copied().cycle().take(ML_DSA_65_SIG).collect())
        }
    }

    fn pq_custody(dir: &Path) -> Custody<Soft> {
        custody(dir, None).with_pq(Box::new(FakePq))
    }

    fn msg(domain: Domain) -> Vec<u8> {
        xone_primitives::hybrid_message(domain, 1, ML_DSA_65, b"payload")
    }

    fn pq_body(domain: Domain, message: &[u8], digest: B256, fence: u64) -> String {
        format!(
            r#"{{"version":1,"algorithm":2,"domain":"{}","digest":"{}","fence":{fence},"message":"{}"}}"#,
            domain.tag(),
            digest,
            hex::encode_prefixed(message)
        )
    }

    fn pq_ok(domain: Domain, fence: u64) -> String {
        let m = msg(domain);
        pq_body(domain, &m, alloy_primitives::keccak256(&m), fence)
    }

    /// An ML-DSA-65 request is signed only on the hybrid V2 domains, only for an `M'` of the named
    /// domain that hashes to the digest, and only by a service with a PQ backend. A classical
    /// request with a message is refused.
    #[test]
    fn ml_dsa_requests_sign_only_their_own_message_on_the_v2_domains() {
        let dir = tempfile::tempdir().unwrap();
        let plain = custody(dir.path(), None);
        let (st, out) = plain.handle("POST", "/v1/sign", pq_ok(Domain::VoteV2, 1).as_bytes());
        assert_eq!(
            (st, out.as_str()),
            (400, r#"{"error":"unsupported_version_or_algorithm"}"#)
        );
        assert_eq!(plain.handle("GET", PQ_PUBLIC_KEYS_PATH, b"").0, 404);
        let dir = tempfile::tempdir().unwrap();
        let c = pq_custody(dir.path());
        for d in PQ_DOMAINS {
            let (st, out) = c.handle("POST", "/v1/sign", pq_ok(d, 1).as_bytes());
            assert_eq!(st, 200, "{d:?} {out}");
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["algorithm"], 2);
            assert_eq!(v["domain"], d.tag());
            let sig = hex::decode(v["signature"].as_str().unwrap()).unwrap();
            assert_eq!(sig.len(), ML_DSA_65_SIG);
            assert_eq!(sig[..32], alloy_primitives::keccak256(msg(d))[..]);
        }
        for d in [
            Domain::SealV1,
            Domain::ValidatorV1,
            Domain::SignTx,
            Domain::TxTyped,
        ] {
            let m = msg(d);
            let (st, out) = c.handle(
                "POST",
                "/v1/sign",
                pq_body(d, &m, alloy_primitives::keccak256(&m), 1).as_bytes(),
            );
            assert_eq!(
                (st, out.as_str()),
                (403, r#"{"error":"domain_not_allowed"}"#),
                "{d:?}"
            );
        }
        let vote = msg(Domain::VoteV2);
        let long = [vote.clone(), vec![0; crate::remote::MAX_PQ_MESSAGE]].concat();
        let bad = [
            // the bytes of a vote under the timeout domain
            pq_body(
                Domain::TimeoutV2,
                &vote,
                alloy_primitives::keccak256(&vote),
                1,
            ),
            // a digest of other bytes
            pq_body(Domain::VoteV2, &vote, B256::repeat_byte(1), 1),
            // over the size cap
            pq_body(Domain::VoteV2, &long, alloy_primitives::keccak256(&long), 1),
            // no message at all
            body(Domain::VoteV2, B256::ZERO, 1).replace(r#""algorithm":1"#, r#""algorithm":2"#),
            // a classical request that carries a message
            pq_ok(Domain::VoteV2, 1).replace(r#""algorithm":2"#, r#""algorithm":1"#),
        ];
        for b in bad {
            let (st, out) = c.handle("POST", "/v1/sign", b.as_bytes());
            assert_eq!(
                (st, out.as_str()),
                (400, r#"{"error":"bad_message"}"#),
                "{b}"
            );
        }
    }

    /// One fence for both algorithms: a holder whose fence is stale gets neither signature, and a
    /// restarted service keeps refusing it.
    #[test]
    fn one_fence_ratchets_both_algorithms_and_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let c = pq_custody(dir.path());
        assert_eq!(
            c.handle("POST", "/v1/sign", pq_ok(Domain::VoteV2, 7).as_bytes())
                .0,
            200
        );
        let stale = c.handle(
            "POST",
            "/v1/sign",
            body(Domain::VoteV2, B256::ZERO, 6).as_bytes(),
        );
        assert_eq!(stale.0, 409, "{}", stale.1);
        assert_eq!(
            c.handle("POST", "/v1/sign", pq_ok(Domain::SealV2, 6).as_bytes())
                .0,
            409
        );
        drop(c);
        let c = pq_custody(dir.path());
        assert_eq!(
            c.handle("POST", "/v1/sign", pq_ok(Domain::TimeoutV2, 6).as_bytes())
                .0,
            409
        );
        assert_eq!(
            c.handle("POST", "/v1/sign", pq_ok(Domain::TimeoutV2, 7).as_bytes())
                .0,
            200
        );
    }

    /// The real client reads the role keys the service holds and gets an ML-DSA-65 signature
    /// through it; against a classical-only service it reads no keys and is refused.
    #[test]
    fn the_client_reads_pq_keys_and_signs_through_the_service() {
        let serve_one = |c: Custody<Soft>| {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/v1/sign", l.local_addr().unwrap());
            let c = Arc::new(c);
            std::thread::spawn(move || serve(c, l));
            HttpRemoteSigner::new(&url, DEFAULT_TIMEOUT, 0, None).unwrap()
        };
        let dir = tempfile::tempdir().unwrap();
        let client = serve_one(pq_custody(dir.path()));
        let keys = client.pq_public_keys().unwrap();
        assert_eq!(
            keys.iter().map(|(d, k)| (*d, k[0])).collect::<Vec<_>>(),
            [(Domain::VoteV2, 7), (Domain::TimeoutV2, 8)]
        );
        let req = PqSignRequest {
            domain: Domain::VoteV2,
            message: msg(Domain::VoteV2).into(),
            fence: FencingToken(3),
        };
        let sig = client.sign_pq(&req).unwrap();
        assert_eq!(sig[..32], alloy_primitives::keccak256(&req.message)[..]);
        let dir = tempfile::tempdir().unwrap();
        let plain = serve_one(custody(dir.path(), None));
        assert_eq!(plain.pq_public_keys().unwrap(), []);
        assert_eq!(
            plain.sign_pq(&req).unwrap_err(),
            crate::remote::Refusal::Http(400)
        );
    }
}
