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
//! ([`ALLOWED_DOMAINS`]) are signed; transaction, authorization and p2p domains are refused.
//! The domain is a label, not part of what is signed (the signature must verify over the node's
//! digest), so any allowed domain signs any digest, `xone/sign-tx` included. Authentication is
//! the control: whoever reaches the socket, holds the token or holds a client certificate can
//! sign any transaction.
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

use crate::remote::{domain_from_tag, ENVELOPE_VERSION, HEALTH_PATH, PUBLIC_KEYS_PATH};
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
    Domain::SyncInfoV2,
    Domain::SignTx,
];

/// Furthest a fence may be ahead of the service clock, in milliseconds (10 minutes). The node
/// uses wall-clock milliseconds at start as its fence.
pub const MAX_FENCE_AHEAD_MS: u64 = 10 * 60 * 1000;

/// Connections served at once; one more gets HTTP 503 and is closed.
pub const MAX_CONNECTIONS: usize = 32;

/// Whole-request deadline: a slow sender cannot hold a connection longer than this.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(5);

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
        let data = crate::secure_file::read_secret_file(path, None, 4096)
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

/// TLS 1.2/1.3 server config that refuses any client without a certificate chaining to `client_ca`.
pub fn tls_server_config(
    cert: &std::path::Path,
    key: &std::path::Path,
    client_ca: &std::path::Path,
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
    ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("unsupported TLS versions: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            crate::remote::load_certs(cert)?,
            crate::remote::load_key(key, None)?,
        )
        .map(Arc::new)
        .map_err(|e| format!("server certificate is not usable: {e}"))
}

#[derive(Deserialize)]
struct Envelope {
    version: u8,
    algorithm: u16,
    domain: String,
    digest: B256,
    fence: u64,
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
        })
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
        if !ALLOWED_DOMAINS.contains(&domain) {
            return (403, err("domain_not_allowed"));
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
    let mut errors = 0u32;
    loop {
        let mut s = match accept() {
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
                tracing::warn!(
                    cap = MAX_CONNECTIONS,
                    "custody: connection cap reached; answering 503"
                );
                s.set_timeouts(None, Some(Duration::from_millis(100)));
                let _ = write_response(&mut s, 503, &err("busy"));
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

/// Releases one connection slot when dropped (also on a panic in the connection thread).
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

fn write_response(s: &mut impl Write, status: u16, out: &str) -> std::io::Result<()> {
    write!(
        s,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
        out.len()
    )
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
        FencingToken, HttpRemoteSigner, RemoteSigner, SignRequest, DEFAULT_TIMEOUT,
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
}
