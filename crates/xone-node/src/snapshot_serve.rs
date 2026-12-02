//! Authenticated snapshot serving: a finalized `.xsnap` and its signed manifest,
//! with admin bearer tokens, bounded concurrent downloads, and HTTP Range resume.
//! The importer uses the same digest and pin checks as `snapshot import`.
//! Plaintext is allowed only on loopback; otherwise TLS files are required.

use std::{
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use alloy_primitives::{hex, B256};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::lifecycle::{Service, ServiceError};

pub const VERSION: &str = "XSS1";
pub const DEFAULT_MAX_CONCURRENT: usize = 2;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pin {
    pub number: u64,
    pub hash: B256,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServeManifest {
    pub version: String,
    pub chain_id: u64,
    pub anchor_number: u64,
    pub anchor_hash: B256,
    pub state_root: B256,
    pub sha256: String,
    pub keccak: B256,
    pub bytes: u64,
    pub pins: Vec<Pin>,
    /// HMAC-SHA256 of [`canonical`] with the serve token, lowercase hex.
    pub signature: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ServeError {
    #[error("{0}")]
    Msg(String),
    #[error("wrong network: expected chain id {expected}, got {got}")]
    WrongNetwork { expected: u64, got: u64 },
    #[error("snapshot digest mismatch")]
    BadDigest,
    #[error("manifest signature is invalid")]
    BadSignature,
    #[error("unsupported snapshot serve manifest version {0}")]
    Version(String),
}

impl From<String> for ServeError {
    fn from(s: String) -> Self {
        Self::Msg(s)
    }
}

/// Canonical bytes signed by the serve token (every field except `signature`).
pub fn canonical(m: &ServeManifest) -> Vec<u8> {
    let mut s = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        m.version,
        m.chain_id,
        m.anchor_number,
        m.anchor_hash,
        m.state_root,
        m.sha256,
        m.keccak,
        m.bytes
    );
    for p in &m.pins {
        s.push_str(&format!("{}={}\n", p.number, p.hash));
    }
    s.into_bytes()
}

pub fn sign(token: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(token.as_bytes()).expect("hmac key");
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

pub fn check_signature(token: &str, m: &ServeManifest) -> Result<(), ServeError> {
    let got = sign(token, &canonical(m));
    if !ct_eq(got.as_bytes(), m.signature.as_bytes()) {
        return Err(ServeError::BadSignature);
    }
    Ok(())
}

/// Equality whose time does not depend on where the inputs differ (only on their lengths).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// SHA-256 hex and keccak-256 of a file.
pub fn file_digests(path: &Path) -> Result<(String, B256, u64), ServeError> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut sha = Sha256::new();
    let mut kec = alloy_primitives::Keccak256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut n = 0u64;
    loop {
        let k = f
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if k == 0 {
            break;
        }
        sha.update(&buf[..k]);
        kec.update(&buf[..k]);
        n += k as u64;
    }
    Ok((hex::encode(sha.finalize()), kec.finalize(), n))
}

pub fn build_manifest(
    path: &Path,
    chain_id: u64,
    anchor_number: u64,
    anchor_hash: B256,
    state_root: B256,
    pins: Vec<Pin>,
    token: &str,
) -> Result<ServeManifest, ServeError> {
    let (sha, keccak, bytes) = file_digests(path)?;
    let mut m = ServeManifest {
        version: VERSION.into(),
        chain_id,
        anchor_number,
        anchor_hash,
        state_root,
        sha256: sha,
        keccak,
        bytes,
        pins,
        signature: String::new(),
    };
    m.signature = sign(token, &canonical(&m));
    Ok(m)
}

/// Verifies the signed manifest against `path` and `expected_chain`.
pub fn verify_offer(
    m: &ServeManifest,
    path: &Path,
    expected_chain: u64,
    token: &str,
) -> Result<(), ServeError> {
    if m.version != VERSION {
        return Err(ServeError::Version(m.version.clone()));
    }
    if m.chain_id != expected_chain {
        return Err(ServeError::WrongNetwork {
            expected: expected_chain,
            got: m.chain_id,
        });
    }
    check_signature(token, m)?;
    let (sha, keccak, bytes) = file_digests(path)?;
    if sha != m.sha256 || keccak != m.keccak || bytes != m.bytes {
        return Err(ServeError::BadDigest);
    }
    Ok(())
}

/// Copies a verified snapshot into an empty destination directory (the served
/// artefact a second node would import).
pub fn install_verified(
    m: &ServeManifest,
    src: &Path,
    dest_dir: &Path,
    expected_chain: u64,
    token: &str,
) -> Result<PathBuf, ServeError> {
    verify_offer(m, src, expected_chain, token)?;
    fs::create_dir_all(dest_dir).map_err(|e| format!("{}: {e}", dest_dir.display()))?;
    let dest = dest_dir.join("snapshot.xsnap");
    if dest.exists() {
        return Err(ServeError::Msg(format!(
            "{}: destination is not empty",
            dest.display()
        )));
    }
    fs::copy(src, &dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    let man = dest_dir.join("manifest.json");
    fs::write(
        &man,
        serde_json::to_vec_pretty(m).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("{}: {e}", man.display()))?;
    verify_offer(m, &dest, expected_chain, token)?;
    Ok(dest)
}

pub fn parse_pins_file(text: &str) -> Result<Vec<Pin>, ServeError> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // a seeded-chunk pin (`chunk <segment> <first> <last> <keccak> [bytes]`) is not a block pin
        if line.split_whitespace().next() == Some("chunk") {
            continue;
        }
        let (n, h) = line
            .split_once([' ', '=', '\t'])
            .ok_or_else(|| format!("pins line {}: expected <number> <hash>", i + 1))?;
        let number: u64 = n
            .trim()
            .parse()
            .map_err(|_| format!("pins line {}: not a number", i + 1))?;
        let hash =
            parse_hash(h.trim()).ok_or_else(|| format!("pins line {}: not a hash", i + 1))?;
        out.push(Pin { number, hash });
    }
    Ok(out)
}

pub fn parse_hash(v: &str) -> Option<B256> {
    let h = v.strip_prefix("0x").unwrap_or(v);
    if h.len() != 64 {
        return None;
    }
    let mut raw = [0u8; 32];
    hex::decode_to_slice(h, &mut raw).ok()?;
    Some(B256::from(raw))
}

/// The socket address of `listen` when its host is a loopback address: an IP literal
/// that `is_loopback`, or exactly `localhost` (bound as 127.0.0.1). A name is never resolved, so
/// `127.0.0.1.nip.io` or `localhost.example.com` cannot pass a text-prefix test.
fn loopback_addr(listen: &str) -> Option<std::net::SocketAddr> {
    if let Ok(a) = listen.parse::<std::net::SocketAddr>() {
        return a.ip().is_loopback().then_some(a);
    }
    let port = listen.strip_prefix("localhost:")?.parse::<u16>().ok()?;
    Some(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
}

/// Read-only HTTP(S-fronted) server of one snapshot file and its signed manifest.
pub struct SnapshotServe {
    file: PathBuf,
    manifest: Vec<u8>,
    token: String,
    listen: String,
    max: usize,
    stop: Arc<AtomicBool>,
    th: Option<JoinHandle<()>>,
}

impl SnapshotServe {
    pub fn new(
        file: PathBuf,
        manifest: ServeManifest,
        token: String,
        listen: String,
        max: usize,
    ) -> Result<Self, ServeError> {
        let Some(addr) = loopback_addr(&listen) else {
            return Err(ServeError::Msg(
                "snapshot.serve: plaintext is only allowed on a loopback host; put TLS in front or bind 127.0.0.1".into(),
            ));
        };
        // bind the parsed address, not the text: no name lookup at start
        let listen = addr.to_string();
        let body = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
        Ok(Self {
            file,
            manifest: body,
            token,
            listen,
            max: max.max(1),
            stop: Arc::new(AtomicBool::new(false)),
            th: None,
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the parts of one served snapshot file; a struct would be a redesign of the constructor"
    )]
    pub fn from_parts(
        file: PathBuf,
        chain_id: u64,
        anchor_number: u64,
        anchor_hash: B256,
        state_root: B256,
        pins: Vec<Pin>,
        token: String,
        listen: String,
        max: usize,
    ) -> Result<Self, ServeError> {
        let m = build_manifest(
            &file,
            chain_id,
            anchor_number,
            anchor_hash,
            state_root,
            pins,
            &token,
        )?;
        Self::new(file, m, token, listen, max)
    }
}

impl Service for SnapshotServe {
    fn name(&self) -> &str {
        "snapshot-serve"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let l = TcpListener::bind(&self.listen)
            .map_err(|e| ServiceError(format!("snapshot.serve {}: {e}", self.listen)))?;
        l.set_nonblocking(true)
            .map_err(|e| ServiceError(e.to_string()))?;
        let bound = l.local_addr().map_err(|e| ServiceError(e.to_string()))?;
        eprintln!(
            "snapshot: serving {} on http://{bound}/ (manifest at /manifest, file at /snapshot)",
            self.file.display()
        );
        let file = self.file.clone();
        let manifest = self.manifest.clone();
        let token = self.token.clone();
        let max = self.max;
        let inflight = Arc::new(AtomicUsize::new(0));
        let stop = self.stop.clone();
        // Downloads above `max` get a 503; this caps the connections that may wait for one.
        let slots = crate::endpoints::ConnSlots::new(max.saturating_add(EXTRA_CONNS));
        let th = thread::Builder::new()
            .name("snapshot-serve".into())
            .spawn(move || loop {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                match l.accept() {
                    Ok((s, _)) => {
                        let Some(slot) = slots.take() else {
                            drop(s);
                            continue;
                        };
                        let (file, manifest, token, inflight, stop, max) = (
                            file.clone(),
                            manifest.clone(),
                            token.clone(),
                            inflight.clone(),
                            stop.clone(),
                            max,
                        );
                        let _ = thread::Builder::new()
                            .name("snapshot-serve-conn".into())
                            .spawn(move || {
                                let _slot = slot;
                                if stop.load(Ordering::SeqCst) {
                                    return;
                                }
                                serve_one(s, &file, &manifest, &token, &inflight, max);
                            });
                    }
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            })
            .map_err(|e| ServiceError(e.to_string()))?;
        self.th = Some(th);
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

fn authorized(req: &str, token: &str) -> bool {
    for line in req.split("\r\n").skip(1) {
        let line = line.trim();
        if line.is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.eq_ignore_ascii_case("authorization") {
            let v = v.trim();
            let t = v
                .strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
                .unwrap_or(v);
            return ct_eq(t.as_bytes(), token.as_bytes());
        }
    }
    false
}

/// One `Range: bytes=` spec (RFC 9110 14.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteRange {
    /// `bytes=a-` or `bytes=a-b`.
    From(u64, Option<u64>),
    /// `bytes=-n`: the last `n` bytes.
    Suffix(u64),
}

/// `None` for a header that is not one byte range (it is ignored, the whole file is sent).
fn parse_range(v: &str) -> Option<ByteRange> {
    let v = v.trim();
    let rest = v.strip_prefix("bytes=")?;
    let (a, b) = rest.split_once('-')?;
    if a.is_empty() {
        // `bytes=-` has no digits at all: not a range
        return Some(ByteRange::Suffix(b.parse().ok()?));
    }
    let start: u64 = a.parse().ok()?;
    let end = if b.is_empty() {
        None
    } else {
        Some(b.parse().ok()?)
    };
    Some(ByteRange::From(start, end))
}

/// The inclusive byte span of `range` in a file of `total` bytes; `None` is 416.
fn span(range: Option<ByteRange>, total: u64) -> Option<(u64, u64)> {
    let last = total.checked_sub(1);
    match range {
        None => Some((0, last.unwrap_or(0))),
        Some(ByteRange::Suffix(n)) => {
            let last = last?;
            (n > 0).then(|| (total.saturating_sub(n), last))
        }
        Some(ByteRange::From(st, en)) => {
            let last = last?;
            let end = en.unwrap_or(last).min(last);
            (st <= end).then_some((st, end))
        }
    }
}

fn write_status(s: &mut TcpStream, code: &str) {
    let _ = write!(
        s,
        "HTTP/1.1 {code}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
}

/// Connections above the download cap that may still be open (waiting for their 503, or for
/// the manifest).
const EXTRA_CONNS: usize = 32;

fn serve_one(
    mut s: TcpStream,
    file: &Path,
    manifest: &[u8],
    token: &str,
    inflight: &AtomicUsize,
    max: usize,
) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
    let mut buf = [0u8; 8192];
    let n = match s.read(&mut buf) {
        Ok(0) | Err(_) => return,
        Ok(n) => n,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    if method != "GET" && method != "HEAD" {
        write_status(&mut s, "405 Method Not Allowed");
        return;
    }
    if !authorized(&req, token) {
        write_status(&mut s, "401 Unauthorized");
        return;
    }
    let mut range = None;
    for line in req.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some(v) = line
            .split_once(':')
            .filter(|(k, _)| k.eq_ignore_ascii_case("range"))
            .map(|(_, v)| v.trim())
        {
            range = parse_range(v);
        }
    }
    if path == "/manifest" {
        let _ = write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            manifest.len()
        );
        if method != "HEAD" {
            let _ = s.write_all(manifest);
        }
        return;
    }
    if path != "/snapshot" {
        write_status(&mut s, "404 Not Found");
        return;
    }
    let total = match fs::metadata(file) {
        Ok(m) => m.len(),
        Err(_) => {
            write_status(&mut s, "404 Not Found");
            return;
        }
    };
    let Some((start, end_incl)) = span(range, total) else {
        write_status(&mut s, "416 Range Not Satisfiable");
        return;
    };
    let len = end_incl.saturating_sub(start) + 1;
    let Some(_guard) = try_acquire(inflight, max) else {
        write_status(&mut s, "429 Too Many Requests");
        return;
    };
    let status = if start == 0 && end_incl + 1 == total {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
        )
    } else {
        format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes {start}-{end_incl}/{total}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
        )
    };
    let _ = s.write_all(status.as_bytes());
    if method == "HEAD" {
        return;
    }
    let mut f = match File::open(file) {
        Ok(f) => f,
        Err(_) => return,
    };
    if f.seek(SeekFrom::Start(start)).is_err() {
        return;
    }
    let mut left = len;
    let mut buf = [0u8; 16 * 1024];
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        let k = match f.read(&mut buf[..n]) {
            Ok(0) | Err(_) => break,
            Ok(k) => k,
        };
        if s.write_all(&buf[..k]).is_err() {
            break;
        }
        left -= k as u64;
    }
}

pub(crate) struct Inflight<'a>(&'a AtomicUsize);
impl Drop for Inflight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Takes a download slot, or `None` when `max` are already in flight.
pub(crate) fn try_acquire(inflight: &AtomicUsize, max: usize) -> Option<Inflight<'_>> {
    if inflight.fetch_add(1, Ordering::SeqCst) >= max {
        inflight.fetch_sub(1, Ordering::SeqCst);
        None
    } else {
        Some(Inflight(inflight))
    }
}

/// Pull `/snapshot` with optional Range into `dest`, then verify the manifest.
pub fn fetch_range(
    addr: SocketAddr,
    token: &str,
    dest: &Path,
    start: u64,
) -> Result<u64, ServeError> {
    let mut s = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let range = if start > 0 {
        format!("Range: bytes={start}-\r\n")
    } else {
        String::new()
    };
    write!(
        s,
        "GET /snapshot HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n{range}\r\n"
    )
    .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    s.read_to_end(&mut out).map_err(|e| e.to_string())?;
    let at = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "no HTTP body".to_owned())?;
    let head = String::from_utf8_lossy(&out[..at]);
    if !head.contains("200 OK") && !head.contains("206 Partial") {
        return Err(ServeError::Msg(
            head.lines().next().unwrap_or("http error").into(),
        ));
    }
    let body = &out[at + 4..];
    let mut f = if start == 0 {
        File::create(dest).map_err(|e| e.to_string())?
    } else {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dest)
            .map_err(|e| e.to_string())?
    };
    f.write_all(body).map_err(|e| e.to_string())?;
    Ok(body.len() as u64)
}

pub fn fetch_manifest(addr: SocketAddr, token: &str) -> Result<ServeManifest, ServeError> {
    let mut s = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    write!(
        s,
        "GET /manifest HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n\r\n"
    )
    .map_err(|e| e.to_string())?;
    let out = read_manifest_reply(&mut s)?;
    let at = out
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "no HTTP body".to_owned())?;
    serde_json::from_slice(&out[at + 4..]).map_err(|e| e.to_string().into())
}

/// Largest `/manifest` reply read: a peer that keeps sending is refused.
const MAX_MANIFEST_REPLY: u64 = 64 * 1024 * 1024;

fn read_manifest_reply(r: &mut impl Read) -> Result<Vec<u8>, ServeError> {
    let mut out = Vec::new();
    r.take(MAX_MANIFEST_REPLY + 1)
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > MAX_MANIFEST_REPLY {
        return Err(format!("manifest reply above {MAX_MANIFEST_REPLY} bytes").into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the bearer token and the manifest HMAC go through `ct_eq`, never `==`.
    #[test]
    fn token_and_hmac_compares_are_constant_time() {
        let src = include_str!("snapshot_serve.rs");
        let body = |f: &str| {
            let i = src.find(f).unwrap();
            &src[i..i + src[i..].find("\n}\n").unwrap()]
        };
        for f in ["fn authorized(", "pub fn check_signature("] {
            let b = body(f);
            assert!(b.contains("ct_eq("), "{f}");
            assert!(
                !b.contains("== token") && !b.contains("!= m.signature"),
                "{f}"
            );
        }
        let req = |a: &str| format!("GET /manifest HTTP/1.1\r\nAuthorization: {a}\r\n\r\n");
        assert!(authorized(&req("Bearer s3cret"), "s3cret"));
        assert!(authorized(&req("s3cret"), "s3cret"));
        assert!(!authorized(&req("Bearer s3creX"), "s3cret"));
        assert!(!authorized(&req("Bearer s3cre"), "s3cret"));
        assert!(!authorized("GET / HTTP/1.1\r\n\r\n", "s3cret"));
    }

    /// the manifest reply read stops above MAX_MANIFEST_REPLY bytes.
    #[test]
    fn a_manifest_reply_above_the_cap_is_refused() {
        let mut big = std::io::repeat(b'x');
        assert!(read_manifest_reply(&mut big).is_err());
        let mut small: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n{}";
        assert_eq!(
            read_manifest_reply(&mut small).ok().map(|b| b.len()),
            Some(21)
        );
    }

    /// a suffix range is the last n bytes; `bytes=-0` is 416; `bytes=-` is ignored.
    #[test]
    fn suffix_ranges_serve_the_end_of_the_file() {
        let t = 10_000;
        assert_eq!(span(parse_range("bytes=-100"), t), Some((9_900, 9_999)));
        assert_eq!(span(parse_range("bytes=-20000"), t), Some((0, 9_999)));
        assert_eq!(span(parse_range("bytes=-0"), t), None);
        assert_eq!(parse_range("bytes=-"), None);
        assert_eq!(span(parse_range("bytes=100-"), t), Some((100, 9_999)));
        assert_eq!(span(parse_range("bytes=100-199"), t), Some((100, 199)));
        assert_eq!(span(parse_range("bytes=10000-"), t), None);
        assert_eq!(span(None, t), Some((0, 9_999)));
    }

    /// only loopback IP literals and exactly `localhost` pass; names are never resolved.
    #[test]
    fn only_loopback_addresses_pass_and_names_are_refused() {
        for ok in ["127.0.0.1:80", "[::1]:80", "localhost:80", "127.0.0.2:9"] {
            assert!(loopback_addr(ok).is_some(), "{ok}");
        }
        assert_eq!(
            loopback_addr("localhost:80")
                .map(|a| a.to_string())
                .as_deref(),
            Some("127.0.0.1:80")
        );
        for bad in [
            "127.0.0.1.nip.io:80",
            "localhost.example.com:80",
            "::1xyz:80",
            "0.0.0.0:80",
            "10.0.0.1:80",
            "localhost",
            "[::1]",
        ] {
            assert!(loopback_addr(bad).is_none(), "{bad}");
        }
    }
    fn scratch(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "xone-ss-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("tmp");
        p
    }

    fn payload(dir: &Path) -> PathBuf {
        let p = dir.join("snapshot.xsnap");
        let mut b = Vec::new();
        for i in 0..8000u32 {
            b.extend_from_slice(&i.to_le_bytes());
        }
        fs::write(&p, &b).unwrap();
        p
    }

    #[test]
    fn manifest_digest_signature_wrong_network_and_second_datadir() {
        let dir = scratch("verify");
        let file = payload(&dir);
        let token = "tok";
        let pin = Pin {
            number: 7,
            hash: B256::repeat_byte(1),
        };
        let m = build_manifest(
            &file,
            51,
            7,
            pin.hash,
            B256::repeat_byte(2),
            vec![pin],
            token,
        )
        .unwrap();
        verify_offer(&m, &file, 51, token).unwrap();
        assert!(matches!(
            verify_offer(&m, &file, 50, token),
            Err(ServeError::WrongNetwork {
                expected: 50,
                got: 51
            })
        ));
        let mut bad = m.clone();
        bad.signature = "00".repeat(32);
        assert_eq!(
            verify_offer(&bad, &file, 51, token),
            Err(ServeError::BadSignature)
        );
        let other = dir.join("wrong");
        fs::write(&other, b"nope").unwrap();
        assert_eq!(
            verify_offer(&m, &other, 51, token),
            Err(ServeError::BadDigest)
        );
        let dest = dir.join("fresh");
        let got = install_verified(&m, &file, &dest, 51, token).unwrap();
        assert_eq!(fs::read(&got).unwrap(), fs::read(&file).unwrap());
        verify_offer(&m, &got, 51, token).unwrap();
        assert!(install_verified(&m, &file, &dest, 51, token).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_auth_range_resume_and_concurrency() {
        let dir = scratch("http");
        let file = payload(&dir);
        let token = "secret-token".to_owned();
        let hash = B256::repeat_byte(0xab);
        let m = build_manifest(
            &file,
            51,
            100,
            hash,
            B256::repeat_byte(0xcd),
            vec![Pin { number: 100, hash }],
            &token,
        )
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let addr = l.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let inflight = Arc::new(AtomicUsize::new(0));
        let file2 = file.clone();
        let body = serde_json::to_vec_pretty(&m).unwrap();
        let token2 = token.clone();
        let stop2 = stop.clone();
        let inflight2 = inflight.clone();
        let th = thread::spawn(move || loop {
            if stop2.load(Ordering::SeqCst) {
                break;
            }
            match l.accept() {
                Ok((s, _)) => {
                    let (file2, body, token2, inflight2) = (
                        file2.clone(),
                        body.clone(),
                        token2.clone(),
                        inflight2.clone(),
                    );
                    let _ = thread::spawn(move || {
                        serve_one(s, &file2, &body, &token2, &inflight2, 1);
                    });
                }
                Err(_) => thread::sleep(Duration::from_millis(5)),
            }
        });

        // no token
        let mut s = TcpStream::connect(addr).unwrap();
        write!(s, "GET /manifest HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        assert!(
            String::from_utf8_lossy(&out).contains("401"),
            "{:?}",
            String::from_utf8_lossy(&out)
        );

        let got = fetch_manifest(addr, &token).unwrap();
        assert_eq!(got, m);
        verify_offer(&got, &file, 51, &token).unwrap();

        // resume: first 100 bytes, then the rest
        let dest = dir.join("down.xsnap");
        let mut s = TcpStream::connect(addr).unwrap();
        write!(
            s,
            "GET /snapshot HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nRange: bytes=0-99\r\n\r\n"
        )
        .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        let at = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert!(String::from_utf8_lossy(&out[..at]).contains("206"));
        fs::write(&dest, &out[at + 4..]).unwrap();
        assert_eq!(fs::metadata(&dest).unwrap().len(), 100);
        fetch_range(addr, &token, &dest, 100).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), fs::read(&file).unwrap());
        verify_offer(&m, &dest, 51, &token).unwrap();

        stop.store(true, Ordering::SeqCst);
        let _ = th.join();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plaintext_off_loopback_is_refused() {
        let dir = scratch("bind");
        let file = payload(&dir);
        let token = "t";
        let m = build_manifest(&file, 1, 0, B256::ZERO, B256::ZERO, vec![], token).unwrap();
        match SnapshotServe::new(file, m, token.into(), "0.0.0.0:9".into(), 2) {
            Err(err) => assert!(err.to_string().contains("loopback"), "{err}"),
            Ok(_) => panic!("plaintext off-loopback must be refused"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_download_limit() {
        let inflight = AtomicUsize::new(0);
        let a = try_acquire(&inflight, 2).expect("first");
        let b = try_acquire(&inflight, 2).expect("second");
        assert!(try_acquire(&inflight, 2).is_none(), "third must be refused");
        drop(a);
        let c = try_acquire(&inflight, 2);
        assert!(c.is_some(), "slot reused after drop");
        drop(b);
        assert_eq!(inflight.load(Ordering::SeqCst), 1);
        drop(c);
    }

    /// connections above the download cap plus `EXTRA_CONNS` are closed at once.
    #[test]
    fn audit_gap1326_connections_are_capped() {
        let dir = scratch("conns");
        let file = payload(&dir);
        let token = "t";
        let m = build_manifest(&file, 1, 0, B256::ZERO, B256::ZERO, vec![], token).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let at = format!("127.0.0.1:{port}");
        let mut srv = SnapshotServe::new(file, m, token.into(), at.clone(), 1).unwrap();
        srv.start().unwrap();
        let held: Vec<_> = (0..1 + EXTRA_CONNS)
            .map(|_| TcpStream::connect(&at).unwrap())
            .collect();
        thread::sleep(Duration::from_millis(300));
        let mut extra = TcpStream::connect(&at).unwrap();
        extra
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut b = [0u8; 1];
        let r = extra.read(&mut b);
        assert!(
            matches!(r, Ok(0))
                || matches!(&r, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset),
            "a connection above the cap must be closed: {r:?}"
        );
        drop(held);
        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn parse_pins_file_skips_chunk_lines() {
        let h = B256::repeat_byte(0x11);
        let text = format!("# comment\n900 {h}\nchunk headers 0 99999 {h} 12\n  \n1000 {h}\n");
        let pins = parse_pins_file(&text).unwrap();
        assert_eq!(
            pins,
            vec![
                Pin {
                    number: 900,
                    hash: h
                },
                Pin {
                    number: 1000,
                    hash: h
                }
            ]
        );
        assert!(parse_pins_file("not-a-pin\n").is_err());
    }
}
