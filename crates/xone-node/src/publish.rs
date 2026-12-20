//! `xone snapshot publish`: stream an authenticated XSNAP to object storage, then write
//! catalog and publish-last metadata. The archive is hashed as it is uploaded;
//! metadata is written only after a GET of the object matches that digest and length.
//! Importers must still use the immutable archive URL and an independently supplied pin,
//! never the latest pointer alone.

use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use alloy_primitives::{hex, B256};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use xone_chainspec::{ChainSpec, Genesis, Network};
use xone_sync::bootstrap::export::Exported;

use crate::{
    observe::wire::{self, parse_target, Target},
    snapshot::export_datadir_to,
};

type HmacSha256 = Hmac<Sha256>;

/// Default multipart part size (above the 5 MiB S3 minimum for non-final parts).
pub const DEFAULT_PART_BYTES: usize = 8 * 1024 * 1024;
/// S3 refuses a non-final multipart part smaller than 5 MiB.
pub const MIN_PART_BYTES: usize = 5 * 1024 * 1024;
/// S3 accepts at most 10,000 parts in one multipart upload.
pub const MAX_PARTS: u32 = 10_000;

/// Refuses a part size the object store would reject, before any request is made.
pub fn check_part_bytes(part_bytes: usize) -> Result<(), String> {
    if part_bytes < MIN_PART_BYTES {
        return Err(format!(
            "--part-bytes: {part_bytes} is below the S3 minimum part size of 5 MiB ({MIN_PART_BYTES})"
        ));
    }
    Ok(())
}

/// Access key and secret used to sign object-store requests. Never printed.
pub struct Creds {
    access: String,
    secret: String,
    token: Option<String>,
}

impl std::fmt::Debug for Creds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Creds")
            .field("access", &self.access)
            .field("secret", &"<redacted>")
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl Creds {
    pub fn new(access: String, secret: String, token: Option<String>) -> Result<Self, String> {
        if access.is_empty() || secret.is_empty() {
            return Err("object-store credentials: access key and secret are required".into());
        }
        Ok(Self {
            access,
            secret,
            token,
        })
    }

    /// `XONE_SNAPSHOT_ACCESS_KEY` / `XONE_SNAPSHOT_SECRET_KEY` (optional
    /// `XONE_SNAPSHOT_SESSION_TOKEN`), else the standard `AWS_*` names. Secrets are not
    /// read from flags.
    pub fn from_env() -> Result<Self, String> {
        let access = std::env::var("XONE_SNAPSHOT_ACCESS_KEY")
            .or_else(|_| std::env::var("AWS_ACCESS_KEY_ID"))
            .map_err(|_| {
                "object-store credentials: set XONE_SNAPSHOT_ACCESS_KEY and XONE_SNAPSHOT_SECRET_KEY (or AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY)"
                    .to_owned()
            })?;
        let secret = std::env::var("XONE_SNAPSHOT_SECRET_KEY")
            .or_else(|_| std::env::var("AWS_SECRET_ACCESS_KEY"))
            .map_err(|_| {
                "object-store credentials: set XONE_SNAPSHOT_SECRET_KEY (or AWS_SECRET_ACCESS_KEY)"
                    .to_owned()
            })?;
        let token = std::env::var("XONE_SNAPSHOT_SESSION_TOKEN")
            .or_else(|_| std::env::var("AWS_SESSION_TOKEN"))
            .ok()
            .filter(|s| !s.is_empty());
        Self::new(access, secret, token)
    }

    /// A two-line file (access key, secret) or an AWS shared-credentials `[default]` profile.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("credentials file {}: {e}", path.display()))?;
        parse_creds_file(&text).map_err(|e| format!("credentials file {}: {e}", path.display()))
    }
}

fn parse_creds_file(text: &str) -> Result<Creds, String> {
    let lines: Vec<&str> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.iter().any(|l| l.contains('=')) {
        let mut access = None;
        let mut secret = None;
        let mut token = None;
        let mut in_default = true;
        for l in lines {
            if l.starts_with('[') {
                in_default = l.eq_ignore_ascii_case("[default]");
                continue;
            }
            if !in_default {
                continue;
            }
            let Some((k, v)) = l.split_once('=') else {
                continue;
            };
            let v = v.trim().trim_matches('"').to_owned();
            match k.trim() {
                "aws_access_key_id" | "access_key" => access = Some(v),
                "aws_secret_access_key" | "secret_key" => secret = Some(v),
                "aws_session_token" | "session_token" => token = Some(v),
                _ => {}
            }
        }
        return Creds::new(
            access.ok_or("missing aws_access_key_id")?,
            secret.ok_or("missing aws_secret_access_key")?,
            token,
        );
    }
    if lines.len() < 2 {
        return Err("expected an access key and a secret, one per line".into());
    }
    Creds::new(lines[0].to_owned(), lines[1].to_owned(), None)
}

/// Where the archive and its metadata are published.
pub struct StoreCfg {
    pub endpoint: String,
    pub bucket: String,
    pub prefix: String,
    pub region: String,
    pub path_style: bool,
    pub part_bytes: usize,
    pub creds: Creds,
    /// Allow plaintext HTTP to a non-loopback host (a private endpoint). Secrets then
    /// travel unencrypted; prefer https.
    pub allow_insecure_http: bool,
}

impl StoreCfg {
    fn target(&self) -> Result<Target, String> {
        parse_target(&self.endpoint, ["https", "http"], "/").map_err(|e| format!("--endpoint: {e}"))
    }

    fn allow_plain(&self, t: &Target) -> bool {
        self.allow_insecure_http || is_loopback(&t.host)
    }

    fn object_url(&self, key: &str) -> String {
        let ep = self.endpoint.trim_end_matches('/');
        format!("{ep}/{}/{key}", self.bucket)
    }
}

/// SIGINT and SIGTERM set the flag so a multipart upload is aborted and no latest pointer is written.
pub fn cancel_flag() -> std::sync::Arc<AtomicBool> {
    let f = std::sync::Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, f.clone());
    let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, f.clone());
    f
}

/// `localhost` or a loopback IP address. A name that only starts with `127.` (such as
/// `127.example.com`) is a remote host and does not get plaintext HTTP.
fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Record written next to the immutable archive, after the uploaded bytes are verified.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Catalog {
    pub version: u32,
    pub network: String,
    pub genesis: String,
    pub anchor: CatalogAnchor,
    pub archive: CatalogArchive,
    #[serde(rename = "unpackedEstimate")]
    pub unpacked_estimate: u64,
    pub exporter: CatalogExporter,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct CatalogAnchor {
    pub number: u64,
    pub hash: String,
    #[serde(rename = "stateRoot")]
    pub state_root: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct CatalogArchive {
    pub digest: String,
    pub length: u64,
    pub key: String,
    pub url: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct CatalogExporter {
    pub client: String,
    pub version: String,
}

/// Outcome of a successful publish: catalog, immutable URL, and the export stats.
#[derive(Debug, Clone)]
pub struct Published {
    pub exported: Exported,
    pub catalog: Catalog,
    pub archive_key: String,
    pub catalog_key: String,
    pub latest_key: String,
    pub archive_url: String,
}

/// Streams the datadir snapshot to `cfg`, verifies the object, then writes catalog and latest.
#[allow(
    clippy::too_many_arguments,
    reason = "the chain spec and genesis, the datadir, the target, the block, the clock and ages, and the cancel flag of one publication; a struct would be a redesign of the publish call"
)]
pub fn publish_datadir(
    spec: &ChainSpec,
    genesis: &Genesis,
    datadir: &Path,
    at: Option<u64>,
    now: u64,
    max_age: u64,
    cfg: &StoreCfg,
    cancel: &AtomicBool,
) -> Result<Published, String> {
    check_part_bytes(cfg.part_bytes)?;
    let genesis_hash = genesis
        .hash(spec)
        .map_err(|e| format!("genesis hash: {e}"))?;
    let network = Network::ALL
        .into_iter()
        .find(|n| n.spec().chain_id == spec.chain_id)
        .map(|n| n.name().to_owned())
        .unwrap_or_else(|| format!("chain-{}", spec.chain_id));
    // Temporary key until the anchor is known from the export trailer / stats.
    // We stream under a unique staging key, then copy is avoided: the final key is
    // {prefix}/{network}/{genesis}/{number}-{hash}.xsnap, which is known after export
    // starts... actually `at` may be known before write. We resolve `at` inside
    // export_datadir_to. Use a staging multipart key, then we would need a copy.
    // Instead, pre-open like export to learn `at`? That would open the datadir twice.
    // Stream to a staging key `.../_tmp/{pid}-{nanos}.xsnap`, verify, write catalog under
    // the immutable name, PutObject-copy? S3 copy adds complexity.
    // Simpler: upload to the immutable anchor key. To know the hash we need the same
    // default_at resolution. export_datadir_to already computes it; we can export to
    // a hashing multipart under a staging key named after process, then PUT the catalog
    // with the real key and also store the archive under the immutable key by uploading
    // once only to the immutable key if `at` is provided.
    // When `at` is None, still use staging then... we can't rename without copy.
    // We'll pass a key function after export? Can't, already streamed.
    // Best: include a small pre-pass? Opening core twice is ok (lock released after first).
    // Actually export_datadir_to holds the lock for the whole export. We'll have publish
    // accept optional known at; if none, open once to resolve at+hash, drop, then stream.
    let (number, hash, state_root) = peek_anchor(spec, genesis, datadir, at, now, max_age)?;
    if cancel.load(Ordering::Relaxed) {
        return Err("publish cancelled".into());
    }
    let prefix = prefix_of(&cfg.prefix, &network, genesis_hash);
    let stem = format!("{number}-{}", hex::encode(hash));
    let archive_key = format!("{prefix}/{stem}.xsnap");
    let catalog_key = format!("{prefix}/{stem}.json");
    let latest_key = format!("{prefix}/latest.json");

    let part_bytes = cfg.part_bytes.max(1);
    let mut up = Multipart::start(cfg, &archive_key, cancel)?;
    let exported = match export_datadir_to(spec, genesis, datadir, &mut up, at, now, max_age) {
        Ok(e) => e,
        Err(e) => {
            up.abort();
            return Err(e);
        }
    };
    if exported.at != number || exported.hash != hash {
        up.abort();
        return Err("the exported anchor moved while publishing".into());
    }
    let (length, digest) = up.finish()?;
    if let Err(e) = verify_remote(cfg, &archive_key, length, &digest, cancel) {
        let _ = delete_object(cfg, &archive_key);
        return Err(e);
    }
    let archive_url = cfg.object_url(&archive_key);
    let catalog = Catalog {
        version: 1,
        network,
        genesis: format!("{genesis_hash:#x}"),
        anchor: CatalogAnchor {
            number,
            hash: format!("{hash:#x}"),
            state_root: format!("{state_root:#x}"),
        },
        archive: CatalogArchive {
            digest: format!("sha256:{}", hex::encode(digest)),
            length,
            key: archive_key.clone(),
            url: archive_url.clone(),
        },
        unpacked_estimate: length,
        exporter: CatalogExporter {
            client: "xone".into(),
            version: env!("CARGO_PKG_VERSION").into(),
        },
    };
    let body = serde_json::to_vec_pretty(&catalog).map_err(|e| e.to_string())?;
    if let Err(e) = put_object(cfg, &catalog_key, &body, "application/json") {
        let _ = delete_object(cfg, &archive_key);
        return Err(e);
    }
    publish_latest(cfg, &latest_key, &catalog_key, &archive_key, &body)?;
    let _ = exported;
    let exported = Exported {
        at: number,
        hash,
        state_root,
        accounts: exported.accounts,
        slots: exported.slots,
        codes: exported.codes,
        headers: exported.headers,
        bodies: exported.bodies,
        bytes: length,
    };
    let _ = part_bytes;
    Ok(Published {
        exported,
        catalog,
        archive_key,
        catalog_key,
        latest_key,
        archive_url,
    })
}

fn prefix_of(prefix: &str, network: &str, genesis: B256) -> String {
    let p = prefix.trim().trim_matches('/');
    let g = hex::encode(genesis);
    if p.is_empty() {
        format!("{network}/{g}")
    } else {
        format!("{p}/{network}/{g}")
    }
}

fn peek_anchor(
    spec: &ChainSpec,
    genesis: &Genesis,
    datadir: &Path,
    at: Option<u64>,
    now: u64,
    max_age: u64,
) -> Result<(u64, B256, B256), String> {
    // A dry export is wasteful; open the same way export does and read head / default_at.
    // We reuse export_datadir_to only for the stream; here we open via a zero-cost path:
    // write 0 bytes? Can't get Exported without writing. Open core like snapshot does.
    let _ = (now, max_age);
    crate::snapshot::anchor_of(spec, genesis, datadir, at)
}

fn verify_remote(
    cfg: &StoreCfg,
    key: &str,
    length: u64,
    digest: &[u8; 32],
    cancel: &AtomicBool,
) -> Result<(), String> {
    let mut s = s3_open(cfg, "GET", key, "", &[], &[])?;
    verify_body(&mut *s, key, length, digest, cancel)
}

/// hashes the GET reply as it arrives. An archive is larger than any reply body this
/// client keeps in memory, so the verify of a real snapshot never reads it whole.
fn verify_body(
    s: &mut dyn Read,
    key: &str,
    length: u64,
    digest: &[u8; 32],
    cancel: &AtomicBool,
) -> Result<(), String> {
    let (head, prefix) = read_head(s).map_err(|e| format!("verify GET of {key}: {e}"))?;
    let status = head
        .split("\r\n")
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u16>().ok())
        .ok_or("invalid HTTP status")?;
    if status != 200 {
        return Err(format!("verify GET of {key} returned HTTP {status}"));
    }
    let declared = head.lines().find_map(|l| {
        l.split_once(':').and_then(|(k, v)| {
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<u64>().ok())
                .flatten()
        })
    });
    let want = declared.unwrap_or(u64::MAX);
    let mut h = Sha256::new();
    let mut got = 0u64;
    let mut take = |b: &[u8], got: &mut u64| {
        let room = usize::try_from(want.saturating_sub(*got)).unwrap_or(usize::MAX);
        let b = &b[..b.len().min(room)];
        h.update(b);
        *got = got.saturating_add(b.len() as u64);
    };
    take(&prefix, &mut got);
    let mut buf = vec![0u8; 64 * 1024];
    while got < want && got <= length {
        if cancel.load(Ordering::Relaxed) {
            return Err("publish cancelled".into());
        }
        let n = match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("verify GET of {key}: {e}")),
        };
        take(&buf[..n], &mut got);
    }
    if cancel.load(Ordering::Relaxed) {
        return Err("publish cancelled".into());
    }
    if got != length {
        return Err(format!(
            "uploaded length mismatch: local {length}, remote {got}"
        ));
    }
    let sum: [u8; 32] = h.finalize().into();
    if &sum != digest {
        return Err("uploaded content digest does not match the stream".into());
    }
    Ok(())
}

/// Status, headers and body of one HTTP reply.
type HttpReply = (u16, Vec<(String, String)>, Vec<u8>);

/// One S3 multipart upload.
struct Multipart<'a> {
    cfg: &'a StoreCfg,
    key: String,
    upload_id: String,
    parts: Vec<(u32, String)>,
    buf: Vec<u8>,
    sha: Sha256,
    n: u64,
    cancel: &'a AtomicBool,
    finished: bool,
    aborted: bool,
    /// Parts allowed in this upload; [`MAX_PARTS`] outside tests.
    max_parts: u32,
}

impl<'a> Multipart<'a> {
    fn start(cfg: &'a StoreCfg, key: &str, cancel: &'a AtomicBool) -> Result<Self, String> {
        let (status, _, body) = s3_request(cfg, "POST", key, "uploads", &[], &[])?;
        if status != 200 && status != 201 {
            return Err(format!(
                "CreateMultipartUpload HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            ));
        }
        let xml = String::from_utf8_lossy(&body);
        let upload_id = xml_field(&xml, "UploadId")
            .ok_or_else(|| "CreateMultipartUpload: no UploadId".to_owned())?;
        Ok(Self {
            cfg,
            key: key.to_owned(),
            upload_id,
            parts: Vec::new(),
            buf: Vec::with_capacity(cfg.part_bytes.max(1)),
            sha: Sha256::new(),
            n: 0,
            cancel,
            finished: false,
            aborted: false,
            max_parts: MAX_PARTS,
        })
    }

    fn flush_part(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        if self.cancel.load(Ordering::Relaxed) {
            // not Interrupted: Write::write_all retries that kind forever
            return Err(io::Error::other("publish cancelled"));
        }
        let n = (self.parts.len() as u32) + 1;
        if n > self.max_parts {
            // refused before the request: the store would reject the complete anyway
            return Err(io::Error::other(format!(
                "the archive needs more than {} parts of {} bytes; raise --part-bytes",
                self.max_parts, self.cfg.part_bytes
            )));
        }
        let q = format!(
            "partNumber={n}&uploadId={}",
            encode_uri(&self.upload_id, true)
        );
        let (status, headers, body) =
            s3_request(self.cfg, "PUT", &self.key, &q, &[], &self.buf).map_err(io::Error::other)?;
        if status != 200 && status != 201 {
            return Err(io::Error::other(format!(
                "UploadPart {n} HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            )));
        }
        let etag = header(&headers, "etag")
            .or_else(|| xml_field(&String::from_utf8_lossy(&body), "ETag"))
            .unwrap_or_else(|| format!("\"{n}\""));
        self.parts.push((n, etag));
        self.buf.clear();
        Ok(())
    }

    fn finish(mut self) -> Result<(u64, [u8; 32]), String> {
        self.flush_part().map_err(|e| e.to_string())?;
        if self.parts.is_empty() {
            // S3 refuses a complete with no parts; put an empty part.
            self.buf.clear();
            // still need at least one part? empty archive is invalid anyway; put 0 bytes.
            let q = format!(
                "partNumber=1&uploadId={}",
                encode_uri(&self.upload_id, true)
            );
            let (status, headers, body) = s3_request(self.cfg, "PUT", &self.key, &q, &[], &[])?;
            if status != 200 && status != 201 {
                self.abort();
                return Err(format!(
                    "UploadPart 1 HTTP {status}: {}",
                    String::from_utf8_lossy(&body)
                ));
            }
            let etag = header(&headers, "etag").unwrap_or_else(|| "\"1\"".into());
            self.parts.push((1, etag));
        }
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (n, etag) in &self.parts {
            let e = xml_escape(etag);
            xml.push_str(&format!(
                "<Part><PartNumber>{n}</PartNumber><ETag>{e}</ETag></Part>"
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let q = format!("uploadId={}", encode_uri(&self.upload_id, true));
        let (status, _, body) = s3_request(self.cfg, "POST", &self.key, &q, &[], xml.as_bytes())?;
        if status != 200 && status != 201 {
            self.abort();
            return Err(format!(
                "CompleteMultipartUpload HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            ));
        }
        self.finished = true;
        let digest: [u8; 32] = self.sha.finalize_reset().into();
        Ok((self.n, digest))
    }

    fn abort(&mut self) {
        if self.finished || self.aborted {
            return;
        }
        self.aborted = true;
        let q = format!("uploadId={}", encode_uri(&self.upload_id, true));
        let _ = s3_request(self.cfg, "DELETE", &self.key, &q, &[], &[]);
    }
}

impl Drop for Multipart<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.abort();
        }
    }
}

impl Write for Multipart<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            // not Interrupted: Write::write_all retries that kind forever
            return Err(io::Error::other("publish cancelled"));
        }
        self.sha.update(buf);
        self.n += buf.len() as u64;
        let cap = self.cfg.part_bytes.max(1);
        let mut off = 0;
        while off < buf.len() {
            let room = cap.saturating_sub(self.buf.len());
            let take = room.min(buf.len() - off);
            self.buf.extend_from_slice(&buf[off..off + take]);
            off += take;
            if self.buf.len() >= cap {
                self.flush_part()?;
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// PUTs `latest.json`. When the PUT reports a failure, the pointer is read back first:
/// a reply lost after the store applied the PUT leaves it naming this archive, and
/// deleting the catalog and archive then would break the live pointer. They are
/// deleted only when the pointer is readable and names another archive (or is
/// missing); when it cannot be read, both are kept and the error says so.
fn publish_latest(
    cfg: &StoreCfg,
    latest_key: &str,
    catalog_key: &str,
    archive_key: &str,
    body: &[u8],
) -> Result<(), String> {
    let Err(e) = put_object(cfg, latest_key, body, "application/json") else {
        return Ok(());
    };
    match latest_names(cfg, latest_key, archive_key) {
        Ok(true) => Ok(()),
        Ok(false) => {
            let _ = delete_object(cfg, catalog_key);
            let _ = delete_object(cfg, archive_key);
            Err(format!(
                "latest pointer not updated; catalog rolled back: {e}"
            ))
        }
        Err(r) => Err(format!(
            "latest pointer state unknown ({r}); kept {catalog_key} and {archive_key}: {e}"
        )),
    }
}

/// Whether the stored `latest.json` names `archive_key`. A missing pointer names nothing.
fn latest_names(cfg: &StoreCfg, latest_key: &str, archive_key: &str) -> Result<bool, String> {
    let (status, _, body) = s3_request(cfg, "GET", latest_key, "", &[], &[])?;
    if status == 404 {
        return Ok(false);
    }
    if status != 200 {
        return Err(format!("GetObject {latest_key} HTTP {status}"));
    }
    let v: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| format!("{latest_key}: {e}"))?;
    Ok(v.pointer("/archive/key")
        .and_then(serde_json::Value::as_str)
        == Some(archive_key))
}

fn put_object(cfg: &StoreCfg, key: &str, body: &[u8], ctype: &str) -> Result<(), String> {
    let extra = [("Content-Type", ctype.to_owned())];
    let (status, _, resp) = s3_request(cfg, "PUT", key, "", &extra, body)?;
    if status != 200 && status != 201 {
        return Err(format!(
            "PutObject {key} HTTP {status}: {}",
            String::from_utf8_lossy(&resp)
        ));
    }
    Ok(())
}

fn delete_object(cfg: &StoreCfg, key: &str) -> Result<(), String> {
    let (status, _, resp) = s3_request(cfg, "DELETE", key, "", &[], &[])?;
    if status != 200 && status != 204 && status != 404 {
        return Err(format!(
            "DeleteObject {key} HTTP {status}: {}",
            String::from_utf8_lossy(&resp)
        ));
    }
    Ok(())
}

fn s3_request(
    cfg: &StoreCfg,
    method: &str,
    key: &str,
    query: &str,
    extra: &[(&str, String)],
    body: &[u8],
) -> Result<HttpReply, String> {
    let mut stream = s3_open(cfg, method, key, query, extra, body)?;
    read_http(&mut *stream)
}

/// Sends one signed request and returns the connection with the reply unread.
fn s3_open(
    cfg: &StoreCfg,
    method: &str,
    key: &str,
    query: &str,
    extra: &[(&str, String)],
    body: &[u8],
) -> Result<Box<dyn wire::Io>, String> {
    let t = cfg.target()?;
    if !t.tls && !cfg.allow_plain(&t) {
        return Err(
            "--endpoint: plaintext HTTP is only allowed for a loopback host; use https:// or --allow-insecure-http"
                .into(),
        );
    }
    let now = SystemTime::now();
    let (date, dt) = amz_date(now);
    let payload = hex::encode(Sha256::digest(body));
    let path = format!("/{}/{}", cfg.bucket, key.trim_start_matches('/'));
    let canon_path = encode_path(&path);
    let host = t.authority();
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    headers.insert("host".into(), host.clone());
    headers.insert("x-amz-content-sha256".into(), payload.clone());
    headers.insert("x-amz-date".into(), dt.clone());
    if let Some(tok) = &cfg.creds.token {
        headers.insert("x-amz-security-token".into(), tok.clone());
    }
    for (k, v) in extra {
        headers.insert(k.to_ascii_lowercase(), v.clone());
    }
    let signed = headers
        .keys()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canon_headers = headers
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.trim()))
        .collect::<String>();
    let canon = format!("{method}\n{canon_path}\n{query}\n{canon_headers}\n{signed}\n{payload}");
    let scope = format!("{date}/{}/s3/aws4_request", cfg.region);
    let sts = format!(
        "AWS4-HMAC-SHA256\n{dt}\n{scope}\n{}",
        hex::encode(Sha256::digest(canon.as_bytes()))
    );
    let sig = hex::encode(sigv4(
        &cfg.creds.secret,
        &date,
        &cfg.region,
        "s3",
        sts.as_bytes(),
    ));
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={sig}",
        cfg.creds.access
    );
    let uri = if query.is_empty() {
        canon_path
    } else {
        format!("{canon_path}?{query}")
    };
    let mut req = format!("{method} {uri} HTTP/1.1\r\n");
    for (k, v) in &headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Authorization: {auth}\r\n"));
    req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    req.push_str("Connection: close\r\n\r\n");
    let (mut stream, ctl) = wire::connect(&t, cfg.allow_plain(&t), Duration::from_secs(30))
        .map_err(|e| format!("connect: {e}"))?;
    let _ = ctl.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = ctl.set_write_timeout(Some(Duration::from_secs(15)));
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("request: {e}"))?;
    Ok(stream)
}

fn read_http(s: &mut dyn Read) -> Result<HttpReply, String> {
    let (head, mut body) = read_message(s).map_err(|e| format!("response: {e}"))?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("invalid HTTP status")?;
    let mut headers = Vec::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    if let Some(len) = header(&headers, "content-length").and_then(|s| s.parse::<usize>().ok()) {
        body.truncate(len);
    }
    Ok((status, headers, body))
}

/// The head of an HTTP message and the body bytes read with it.
fn read_head(s: &mut dyn Read) -> io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let split = loop {
        let n = s.read(&mut tmp)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = find_blank(&buf) {
            break i;
        }
        if buf.len() > 1024 * 1024 {
            return Err(io::Error::other("HTTP headers too large"));
        }
    };
    let head = String::from_utf8(buf[..split].to_vec())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok((head, buf[split + 4..].to_vec()))
}

/// A whole HTTP message; the body is capped at 64 MiB (the verify GET streams instead).
fn read_message(s: &mut dyn Read) -> io::Result<(String, Vec<u8>)> {
    let (head, mut body) = read_head(s)?;
    let mut tmp = [0u8; 4096];
    let len = head.lines().find_map(|l| {
        l.split_once(':').and_then(|(k, v)| {
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
    });
    if let Some(len) = len {
        while body.len() < len {
            let n = s.read(&mut tmp)?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
            if body.len() > 64 * 1024 * 1024 {
                return Err(io::Error::other("HTTP body too large"));
            }
        }
        body.truncate(len);
    }
    Ok((head, body))
}

fn find_blank(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

fn xml_field(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = xml.split(&open).nth(1)?;
    let v = s.split(&close).next()?;
    Some(v.trim().trim_matches('"').to_owned())
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn encode_uri(s: &str, encode_slash: bool) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        let keep = matches!(*b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~')
            || (*b == b'/' && !encode_slash);
        if keep {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn encode_path(path: &str) -> String {
    encode_uri(path, false)
}

fn sigv4(secret: &str, date: &str, region: &str, service: &str, sts: &[u8]) -> [u8; 32] {
    let k_date = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_reg = hmac(&k_date, region.as_bytes());
    let k_svc = hmac(&k_reg, service.as_bytes());
    let k_sig = hmac(&k_svc, b"aws4_request");
    hmac(&k_sig, sts)
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC key");
    m.update(data);
    m.finalize().into_bytes().into()
}

fn amz_date(t: SystemTime) -> (String, String) {
    let s = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let (y, mo, d, h, mi, se) = civil(s);
    (
        format!("{y:04}{mo:02}{d:02}"),
        format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{se:02}Z"),
    )
}

fn civil(mut secs: u64) -> (u32, u32, u32, u32, u32, u32) {
    let se = (secs % 60) as u32;
    secs /= 60;
    let mi = (secs % 60) as u32;
    secs /= 60;
    let h = (secs % 24) as u32;
    let mut days = secs / 24;
    let mut y = 1970u32;
    loop {
        let ly = if y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400)) {
            366
        } else {
            365
        };
        if days < ly {
            break;
        }
        days -= ly;
        y += 1;
    }
    let md = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut mo = 1u32;
    for (i, mut n) in md.into_iter().enumerate() {
        if i == 1 && y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400)) {
            n = 29;
        }
        if days < n {
            mo = i as u32 + 1;
            break;
        }
        days -= n;
    }
    (y, mo, days as u32 + 1, h, mi, se)
}

#[cfg(test)]
mod tests {
    use super::*;

    proptest::proptest! {
        /// A name that only starts with `127.` is never loopback; an IP agrees with std.
        #[test]
        fn prop_is_loopback_matches_the_address(name in "127\\.[a-z]{1,8}\\.[a-z]{2,4}", a: std::net::Ipv4Addr, b: std::net::Ipv6Addr) {
            proptest::prop_assert!(!is_loopback(&name));
            proptest::prop_assert_eq!(is_loopback(&a.to_string()), a.is_loopback());
            proptest::prop_assert_eq!(is_loopback(&format!("[{b}]")), b.is_loopback());
        }
    }
    use std::{
        collections::HashMap,
        io::Write,
        net::TcpListener,
        sync::{Arc, Mutex},
        thread,
    };

    struct Obj {
        bytes: Vec<u8>,
    }
    struct Upload {
        key: String,
        parts: BTreeMap<u32, Vec<u8>>,
    }
    struct Mock {
        objects: HashMap<String, Obj>,
        uploads: HashMap<String, Upload>,
        next: u32,
        fail_part: Option<u32>,
        corrupt_get: bool,
        refuse_complete: bool,
    }

    fn serve(m: Arc<Mutex<Mock>>) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        thread::spawn(move || {
            for s in l.incoming().flatten() {
                let _ = handle(s, &m);
            }
        });
        format!("http://{addr}")
    }

    fn handle(mut s: std::net::TcpStream, m: &Arc<Mutex<Mock>>) -> io::Result<()> {
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
        let (head, body) = read_message(&mut s)?;
        let mut lines = head.split("\r\n");
        let req = lines.next().unwrap_or("");
        let mut it = req.split_whitespace();
        let method = it.next().unwrap_or("");
        let pathq = it.next().unwrap_or("");
        let (path, query) = pathq.split_once('?').unwrap_or((pathq, ""));
        let (status, ctype, out) = dispatch(m, method, path, query, body);
        if method == "PUT" && path.contains("drop-reply") {
            // the store applied the PUT but the reply is lost
            return Ok(());
        }
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nETag: \"p\"\r\nConnection: close\r\n\r\n",
            out.len()
        );
        s.write_all(resp.as_bytes())?;
        s.write_all(&out)?;
        Ok(())
    }

    fn dispatch(
        m: &Arc<Mutex<Mock>>,
        method: &str,
        path: &str,
        query: &str,
        body: Vec<u8>,
    ) -> (u16, &'static str, Vec<u8>) {
        // path: /bucket/key...
        let path = percent_decode(path);
        let mut segs = path.trim_start_matches('/').splitn(2, '/');
        let _bucket = segs.next().unwrap_or("");
        let key = segs.next().unwrap_or("").to_owned();
        let q: HashMap<&str, &str> = query
            .split('&')
            .filter(|s| !s.is_empty())
            .map(|s| s.split_once('=').unwrap_or((s, "")))
            .collect();
        let mut g = m.lock().unwrap();
        if method == "POST" && q.contains_key("uploads") {
            g.next += 1;
            let id = format!("up-{}", g.next);
            g.uploads.insert(
                id.clone(),
                Upload {
                    key: key.clone(),
                    parts: BTreeMap::new(),
                },
            );
            let xml = format!(
                "<InitiateMultipartUploadResult><UploadId>{id}</UploadId></InitiateMultipartUploadResult>"
            );
            return (200, "application/xml", xml.into_bytes());
        }
        if method == "PUT" && q.contains_key("uploadId") {
            let id = percent_decode(q.get("uploadId").copied().unwrap_or(""));
            let part: u32 = q
                .get("partNumber")
                .copied()
                .unwrap_or("0")
                .parse()
                .unwrap_or(0);
            if g.fail_part == Some(part) {
                return (500, "text/plain", b"fail".to_vec());
            }
            let Some(u) = g.uploads.get_mut(&id) else {
                return (404, "text/plain", b"no upload".to_vec());
            };
            u.parts.insert(part, body);
            return (200, "application/xml", Vec::new());
        }
        if method == "POST" && q.contains_key("uploadId") {
            if g.refuse_complete {
                return (500, "text/plain", b"no".to_vec());
            }
            let id = percent_decode(q.get("uploadId").copied().unwrap_or(""));
            let Some(u) = g.uploads.remove(&id) else {
                return (404, "text/plain", b"no upload".to_vec());
            };
            let mut bytes = Vec::new();
            for (_, p) in u.parts {
                bytes.extend(p);
            }
            g.objects.insert(u.key, Obj { bytes });
            return (
                200,
                "application/xml",
                b"<CompleteMultipartUploadResult/>".to_vec(),
            );
        }
        if method == "DELETE" && q.contains_key("uploadId") {
            let id = percent_decode(q.get("uploadId").copied().unwrap_or(""));
            g.uploads.remove(&id);
            return (204, "text/plain", Vec::new());
        }
        if method == "PUT" && key.contains("refuse-put") {
            return (500, "text/plain", b"refused".to_vec());
        }
        if method == "PUT" {
            g.objects.insert(key, Obj { bytes: body });
            return (200, "text/plain", Vec::new());
        }
        if method == "GET" {
            let Some(o) = g.objects.get(&key) else {
                return (404, "text/plain", b"missing".to_vec());
            };
            let mut b = o.bytes.clone();
            if g.corrupt_get && !b.is_empty() {
                b[0] ^= 0xff;
            }
            return (200, "application/octet-stream", b);
        }
        if method == "DELETE" {
            g.objects.remove(&key);
            return (204, "text/plain", Vec::new());
        }
        (400, "text/plain", b"unsupported".to_vec())
    }

    fn percent_decode(s: &str) -> String {
        let mut out = Vec::new();
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' && i + 2 < b.len() {
                if let Ok(v) =
                    u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or(""), 16)
                {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn cfg(ep: &str, creds: Creds, part: usize) -> StoreCfg {
        StoreCfg {
            endpoint: ep.to_owned(),
            bucket: "snaps".into(),
            prefix: "xone".into(),
            region: "us-east-1".into(),
            path_style: true,
            part_bytes: part,
            creds,
            allow_insecure_http: false,
        }
    }

    fn write_all(
        cfg: &StoreCfg,
        key: &str,
        data: &[u8],
        cancel: &AtomicBool,
    ) -> Result<(u64, [u8; 32]), String> {
        let mut up = Multipart::start(cfg, key, cancel)?;
        up.write_all(data).map_err(|e| e.to_string())?;
        up.finish()
    }

    /// only loopback addresses and `localhost` count as loopback.
    #[test]
    fn audit_gap1320_a_127_prefixed_name_is_not_loopback() {
        for h in ["localhost", "127.0.0.1", "127.8.9.10", "::1", "[::1]"] {
            assert!(is_loopback(h), "{h}");
        }
        for h in [
            "127.example.com",
            "127.0.0.1.nip.io",
            "10.0.0.1",
            "example.com",
            "::2",
        ] {
            assert!(!is_loopback(h), "{h}");
        }
    }

    #[test]
    fn creds_file_and_debug_hide_the_secret() {
        let c = parse_creds_file(
            "[default]\naws_access_key_id = AKIA\naws_secret_access_key = s3cret\n",
        )
        .unwrap();
        let d = format!("{c:?}");
        assert!(d.contains("AKIA"));
        assert!(!d.contains("s3cret"));
        assert!(d.contains("<redacted>"));
    }

    /// the verify GET hashes a reply larger than the 64 MiB body cap without keeping it,
    /// and still refuses a reply whose bytes differ.
    #[test]
    fn audit_gap1315_verify_streams_an_archive_past_the_body_cap() {
        let n: u64 = 65 * 1024 * 1024 + 3;
        let reply = |byte: u8| {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n");
            io::Cursor::new(head.into_bytes()).chain(io::repeat(byte).take(n))
        };
        let mut h = Sha256::new();
        io::copy(&mut io::repeat(7).take(n), &mut h).unwrap();
        let dig: [u8; 32] = h.finalize().into();
        let cancel = AtomicBool::new(false);
        verify_body(&mut reply(7), "k", n, &dig, &cancel).unwrap();
        let e = verify_body(&mut reply(8), "k", n, &dig, &cancel).unwrap_err();
        assert!(e.contains("digest"), "{e}");
        let e = verify_body(&mut reply(7), "k", n - 1, &dig, &cancel).unwrap_err();
        assert!(e.contains("length"), "{e}");
        // the old path refuses this reply outright
        assert!(read_message(&mut reply(7)).is_err());
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(2))]
        /// Property: for any archive length past the 64 MiB body cap and any one
        /// changed length or one changed byte (in the head or in the tail past the cap), the
        /// streaming verify accepts exactly the true archive.
        #[test]
        fn prop_verify_streams_any_archive_past_the_body_cap(
            extra in 1u64..4096,
            byte in 0u8..=255,
            flip in 1u8..=255,
            short in proptest::prelude::any::<bool>(),
            tail in proptest::prelude::any::<bool>(),
            pos in proptest::prelude::any::<u64>(),
        ) {
            let n = 64 * 1024 * 1024 + extra;
            let reply = |b: u8, len: u64| {
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n");
                io::Cursor::new(head.into_bytes()).chain(io::repeat(b).take(len))
            };
            let cap = 64 * 1024 * 1024;
            // the true archive with exactly one byte changed at `off`
            let off = if tail { cap + pos % extra } else { pos % cap };
            let one_off = || {
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n");
                io::Cursor::new(head.into_bytes())
                    .chain(io::repeat(byte).take(off))
                    .chain(io::repeat(byte ^ flip).take(1))
                    .chain(io::repeat(byte).take(n - off - 1))
            };
            let mut h = Sha256::new();
            io::copy(&mut io::repeat(byte).take(n), &mut h).unwrap();
            let dig: [u8; 32] = h.finalize().into();
            let cancel = AtomicBool::new(false);
            proptest::prop_assert!(verify_body(&mut reply(byte, n), "k", n, &dig, &cancel).is_ok());
            proptest::prop_assert!(verify_body(&mut one_off(), "k", n, &dig, &cancel).is_err());
            let want = if short { n - 1 } else { n + 1 };
            proptest::prop_assert!(verify_body(&mut reply(byte, n), "k", want, &dig, &cancel).is_err());
        }
    }

    #[test]
    fn multipart_publish_verifies_and_leaves_no_open_upload() {
        let mock = Arc::new(Mutex::new(Mock {
            objects: HashMap::new(),
            uploads: HashMap::new(),
            next: 0,
            fail_part: None,
            corrupt_get: false,
            refuse_complete: false,
        }));
        let ep = serve(mock.clone());
        let creds = Creds::new("AKIA".into(), "secret".into(), None).unwrap();
        let cfg = cfg(&ep, creds, 8);
        let cancel = AtomicBool::new(false);
        let data = b"authenticated-xsnap-bytes-0123456789";
        let (n, dig) = write_all(&cfg, "tmp/a.xsnap", data, &cancel).unwrap();
        assert_eq!(n, data.len() as u64);
        verify_remote(&cfg, "tmp/a.xsnap", n, &dig, &cancel).unwrap();
        put_object(&cfg, "tmp/a.json", b"{}", "application/json").unwrap();
        assert!(mock.lock().unwrap().uploads.is_empty());
        assert_eq!(
            mock.lock()
                .unwrap()
                .objects
                .get("tmp/a.xsnap")
                .unwrap()
                .bytes,
            data
        );
    }

    #[test]
    fn upload_failure_aborts_and_publishes_no_pointer() {
        let mock = Arc::new(Mutex::new(Mock {
            objects: HashMap::new(),
            uploads: HashMap::new(),
            next: 0,
            fail_part: Some(1),
            corrupt_get: false,
            refuse_complete: false,
        }));
        let ep = serve(mock.clone());
        let creds = Creds::new("AKIA".into(), "secret".into(), None).unwrap();
        let cfg = cfg(&ep, creds, 8);
        let cancel = AtomicBool::new(false);
        let err = write_all(&cfg, "tmp/b.xsnap", b"abcdef", &cancel).unwrap_err();
        assert!(err.contains("UploadPart") || err.contains("500"), "{err}");
        let g = mock.lock().unwrap();
        assert!(g.uploads.is_empty(), "unclosed multipart");
        assert!(!g.objects.contains_key("tmp/b.xsnap"));
        assert!(!g.objects.contains_key("tmp/latest.json"));
    }

    #[test]
    fn cancel_aborts_and_publishes_no_pointer() {
        let mock = Arc::new(Mutex::new(Mock {
            objects: HashMap::new(),
            uploads: HashMap::new(),
            next: 0,
            fail_part: None,
            corrupt_get: false,
            refuse_complete: false,
        }));
        let ep = serve(mock.clone());
        let creds = Creds::new("AKIA".into(), "secret".into(), None).unwrap();
        let cfg = cfg(&ep, creds, 4);
        let cancel = AtomicBool::new(false);
        let mut up = Multipart::start(&cfg, "tmp/c.xsnap", &cancel).unwrap();
        up.write_all(b"1234").unwrap();
        cancel.store(true, Ordering::Relaxed);
        let e = up.write_all(b"5678").unwrap_err();
        assert!(e.to_string().contains("cancelled"), "{e}");
        drop(up);
        thread::sleep(Duration::from_millis(50));
        let g = mock.lock().unwrap();
        assert!(g.uploads.is_empty(), "unclosed multipart");
        assert!(g.objects.is_empty());
    }

    #[test]
    fn incorrect_remote_bytes_leave_no_catalog() {
        let mock = Arc::new(Mutex::new(Mock {
            objects: HashMap::new(),
            uploads: HashMap::new(),
            next: 0,
            fail_part: None,
            corrupt_get: true,
            refuse_complete: false,
        }));
        let ep = serve(mock.clone());
        let creds = Creds::new("AKIA".into(), "secret".into(), None).unwrap();
        let cfg = cfg(&ep, creds, 64);
        let cancel = AtomicBool::new(false);
        let (n, dig) = write_all(&cfg, "tmp/d.xsnap", b"payload-bytes", &cancel).unwrap();
        let e = verify_remote(&cfg, "tmp/d.xsnap", n, &dig, &cancel).unwrap_err();
        assert!(e.contains("digest"), "{e}");
        // publish_datadir would delete the archive; unit-test the delete path
        delete_object(&cfg, "tmp/d.xsnap").unwrap();
        let g = mock.lock().unwrap();
        assert!(!g.objects.contains_key("tmp/d.xsnap"));
        assert!(!g.objects.contains_key("tmp/d.json"));
        assert!(g.uploads.is_empty());
    }

    fn mock() -> Arc<Mutex<Mock>> {
        Arc::new(Mutex::new(Mock {
            objects: HashMap::new(),
            uploads: HashMap::new(),
            next: 0,
            fail_part: None,
            corrupt_get: false,
            refuse_complete: false,
        }))
    }

    #[test]
    fn part_bytes_below_5_mib_is_refused_before_any_request() {
        let m = mock();
        let ep = serve(m.clone());
        let creds = Creds::new("AKIA".into(), "secret".into(), None).unwrap();
        let cfg = cfg(&ep, creds, MIN_PART_BYTES - 1);
        let net = Network::Apothem;
        let (spec, genesis) = (net.spec(), net.genesis().unwrap());
        let cancel = AtomicBool::new(false);
        let dir = Path::new("/nonexistent-xone-publish-test");
        let e = publish_datadir(&spec, &genesis, dir, None, 0, 0, &cfg, &cancel).unwrap_err();
        assert!(e.contains("5 MiB"), "{e}");
        let g = m.lock().unwrap();
        assert_eq!(g.next, 0, "no upload was started");
        assert!(g.objects.is_empty() && g.uploads.is_empty());
        assert!(check_part_bytes(MIN_PART_BYTES).is_ok());
        assert!(check_part_bytes(DEFAULT_PART_BYTES).is_ok());
    }

    #[test]
    fn an_archive_needing_too_many_parts_is_refused_and_aborted() {
        let m = mock();
        let ep = serve(m.clone());
        let creds = Creds::new("AKIA".into(), "secret".into(), None).unwrap();
        let cfg = cfg(&ep, creds, 4);
        let cancel = AtomicBool::new(false);
        let mut up = Multipart::start(&cfg, "tmp/p.xsnap", &cancel).unwrap();
        up.max_parts = 2;
        let e = up.write_all(b"aaaabbbbcccc").unwrap_err();
        assert!(e.to_string().contains("raise --part-bytes"), "{e}");
        assert_eq!(
            m.lock()
                .unwrap()
                .uploads
                .values()
                .map(|u| u.parts.len())
                .sum::<usize>(),
            2
        );
        drop(up);
        thread::sleep(Duration::from_millis(50));
        let g = m.lock().unwrap();
        assert!(g.uploads.is_empty(), "unclosed multipart");
        assert!(g.objects.is_empty());
    }

    #[test]
    fn a_lost_reply_after_an_applied_latest_put_keeps_both_objects() {
        let m = mock();
        let ep = serve(m.clone());
        let creds = Creds::new("AKIA".into(), "secret".into(), None).unwrap();
        let cfg = cfg(&ep, creds, MIN_PART_BYTES);
        let (latest, catalog, archive) = (
            "drop-reply/latest.json",
            "drop-reply/1-ab.json",
            "drop-reply/1-ab.xsnap",
        );
        let body = br#"{"archive":{"key":"drop-reply/1-ab.xsnap"}}"#;
        {
            let mut g = m.lock().unwrap();
            g.objects.insert(
                archive.into(),
                Obj {
                    bytes: b"x".to_vec(),
                },
            );
            g.objects.insert(
                catalog.into(),
                Obj {
                    bytes: body.to_vec(),
                },
            );
        }
        publish_latest(&cfg, latest, catalog, archive, body).unwrap();
        let g = m.lock().unwrap();
        assert!(g.objects.contains_key(archive) && g.objects.contains_key(catalog));
        assert_eq!(g.objects.get(latest).unwrap().bytes, body);
    }

    #[test]
    fn a_refused_latest_put_rolls_back_only_when_the_pointer_names_another_archive() {
        let m = mock();
        let ep = serve(m.clone());
        let creds = Creds::new("AKIA".into(), "secret".into(), None).unwrap();
        let cfg = cfg(&ep, creds, MIN_PART_BYTES);
        let (latest, catalog, archive) = (
            "refuse-put/latest.json",
            "refuse-put/2-cd.json",
            "refuse-put/2-cd.xsnap",
        );
        let old = br#"{"archive":{"key":"refuse-put/1-ab.xsnap"}}"#;
        {
            let mut g = m.lock().unwrap();
            g.objects.insert(
                archive.into(),
                Obj {
                    bytes: b"x".to_vec(),
                },
            );
            g.objects.insert(
                catalog.into(),
                Obj {
                    bytes: b"{}".to_vec(),
                },
            );
            g.objects.insert(
                latest.into(),
                Obj {
                    bytes: old.to_vec(),
                },
            );
        }
        let body = br#"{"archive":{"key":"refuse-put/2-cd.xsnap"}}"#;
        let e = publish_latest(&cfg, latest, catalog, archive, body).unwrap_err();
        assert!(e.contains("rolled back"), "{e}");
        let g = m.lock().unwrap();
        assert!(!g.objects.contains_key(archive) && !g.objects.contains_key(catalog));
        assert_eq!(g.objects.get(latest).unwrap().bytes, old);
        drop(g);
        // an unreadable pointer keeps both objects
        {
            let mut g = m.lock().unwrap();
            g.objects.insert(
                archive.into(),
                Obj {
                    bytes: b"x".to_vec(),
                },
            );
            g.objects.insert(
                catalog.into(),
                Obj {
                    bytes: b"{}".to_vec(),
                },
            );
            g.objects.insert(
                latest.into(),
                Obj {
                    bytes: b"not json".to_vec(),
                },
            );
        }
        let e = publish_latest(&cfg, latest, catalog, archive, body).unwrap_err();
        assert!(e.contains("kept"), "{e}");
        let g = m.lock().unwrap();
        assert!(g.objects.contains_key(archive) && g.objects.contains_key(catalog));
    }
}
