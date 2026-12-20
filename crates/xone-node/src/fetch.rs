//! HTTPS (and loopback HTTP) snapshot fetch with SHA-256 checksum and Range resume.
//!
//! A remote `http://` URL is refused unless the host is loopback. Credentials in the URL
//! are refused. The file is hashed only after the transfer finishes; a wrong checksum is
//! a hard error and the file is not used for import. An interrupted transfer leaves the
//! partial file so the next call can resume with `Range`.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
    time::Duration,
};

use sha2::{Digest, Sha256};

use crate::observe::wire::{connect, parse_target, Target};

/// Expected SHA-256 digest of the completed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checksum(pub [u8; 32]);

impl Checksum {
    /// Parse `sha256:<64 hex>` or a bare 64-hex digest.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let hex = s
            .strip_prefix("sha256:")
            .or_else(|| s.strip_prefix("SHA256:"))
            .unwrap_or(s);
        if hex.len() != 64 {
            return Err("checksum: expected sha256:<64 hex characters>".into());
        }
        let mut out = [0u8; 32];
        alloy_primitives::hex::decode_to_slice(hex, &mut out)
            .map_err(|_| "checksum: not hexadecimal".to_owned())?;
        Ok(Self(out))
    }

    pub fn hex(&self) -> String {
        format!("sha256:{}", alloy_primitives::hex::encode(self.0))
    }

    pub fn of_path(path: &Path) -> Result<Self, String> {
        let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut h = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        Ok(Self(h.finalize().into()))
    }
}

/// True when `s` is an http(s) URL, not a local path.
pub fn is_url(s: &str) -> bool {
    let s = s.trim();
    s.starts_with("https://") || s.starts_with("http://")
}

fn allow_plaintext(t: &Target) -> bool {
    matches!(t.host.as_str(), "127.0.0.1" | "localhost" | "::1")
}

/// What a download is, for its size limit. Each default is far above a real file of
/// that kind; the commands take `--download.max-size` to change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A snapshot archive (`xone snapshot import --in`, fallback providers).
    Snapshot,
    /// One era1 or EraE history file.
    Era,
    /// A mirror's index page or checksum list, read whole into memory.
    Listing,
}

impl Kind {
    /// The largest file of this kind that is downloaded when no limit is given.
    pub const fn default_max(self) -> u64 {
        match self {
            Self::Snapshot => 2 << 40,
            Self::Era => 4 << 30,
            Self::Listing => 16 << 20,
        }
    }
}

/// Download `url` into `dest`, resuming from a partial file when `dest` already exists.
/// When `checksum` is set, the completed file must match it or the call fails. The body stops at
/// the length the server declared; without one, at [`Kind::Snapshot`]'s default maximum.
pub fn download(url: &str, dest: &Path, checksum: Option<&Checksum>) -> Result<u64, String> {
    download_kind(url, dest, checksum, Kind::Snapshot.default_max())
}

/// [`download`] where a reply that declares no length stops at `no_length_max` bytes of file.
/// A declared length is the limit otherwise.
pub fn download_kind(
    url: &str,
    dest: &Path,
    checksum: Option<&Checksum>,
    no_length_max: u64,
) -> Result<u64, String> {
    download_with(url, dest, checksum, u64::MAX, no_length_max)
}

/// [`download`] for a file of at most `max` bytes, declared length or not. Either way the body
/// stops at the length the server declared: a longer body, or a file above `max`, is
/// removed and refused.
pub fn download_max(
    url: &str,
    dest: &Path,
    checksum: Option<&Checksum>,
    max: u64,
) -> Result<u64, String> {
    download_with(url, dest, checksum, max, max)
}

fn download_with(
    url: &str,
    dest: &Path,
    checksum: Option<&Checksum>,
    max: u64,
    no_length_max: u64,
) -> Result<u64, String> {
    let t = parse_target(url, ["https", "http"], "/").map_err(|e| format!("--in: {e}"))?;
    if !t.tls && !allow_plaintext(&t) {
        return Err(
            "--in: plaintext HTTP is only allowed for a loopback host; use https://".into(),
        );
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let already = dest.metadata().map(|m| m.len()).unwrap_or(0);
    let (status, total, written) = fetch_once(&t, dest, already, max, no_length_max)?;
    let size = dest.metadata().map(|m| m.len()).unwrap_or(0);
    if let Some(total) = total {
        if size < total {
            return Err(format!(
                "download interrupted at byte {size} of {total} (status {status}); rerun the same command to resume"
            ));
        }
    }
    if total.is_none() && checksum.is_none() {
        // a bare close is all that ended the body: a cut reply would pass as complete
        let _ = fs::remove_file(dest);
        return Err(format!(
            "download: the reply has no length and no checksum was given, so a cut body cannot be told from a complete one (status {status})"
        ));
    }
    if let Some(sum) = checksum {
        let got = Checksum::of_path(dest)?;
        if got != *sum {
            // a kept file would be resumed (416) and refused again on every rerun
            let removed = fs::remove_file(dest).is_ok();
            return Err(format!(
                "checksum mismatch: expected {}, got {}{}",
                sum.hex(),
                got.hex(),
                if removed {
                    "; the downloaded file was removed"
                } else {
                    ""
                }
            ));
        }
    }
    Ok(written)
}

/// Bytes `start..start+len` of `url`, by one `Range` request. Only a 206 whose `Content-Range`
/// starts at `start` is accepted, and the body must be exactly `len` bytes: a server without range
/// support (200) or a short or long body is an error. The caller bounds `len`.
pub fn fetch_range(url: &str, start: u64, len: u64) -> Result<Vec<u8>, String> {
    let t = parse_target(url, ["https", "http"], "/").map_err(|e| format!("webseed: {e}"))?;
    if !t.tls && !allow_plaintext(&t) {
        return Err("webseed: plaintext HTTP is only allowed for a loopback host".into());
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    let (mut stream, _) = connect(&t, allow_plaintext(&t), Duration::from_secs(10))
        .map_err(|e| format!("connect: {e}"))?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: xone\r\nAccept: */*\r\nAccept-Encoding: identity\r\nRange: bytes={start}-{}\r\nConnection: close\r\n\r\n",
        t.path,
        t.authority(),
        start + len - 1
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| format!("request: {e}"))?;
    let (status, headers, mut body) = read_headers(&mut *stream)?;
    if chunked(&headers)? {
        return Err("webseed: a chunked reply to a Range request".into());
    }
    if status != 206 || content_range(&headers).map(|(s, _)| s) != Some(Some(start)) {
        return Err(format!(
            "webseed: expected 206 from byte {start}, got status {status}"
        ));
    }
    // read at most one byte past `len`, to see an overlong body
    let left = (len + 1).saturating_sub(body.len() as u64);
    (&mut *stream)
        .take(left)
        .read_to_end(&mut body)
        .map_err(|e| format!("download: {e}"))?;
    if body.len() as u64 != len {
        return Err(format!("webseed: got {} bytes, wanted {len}", body.len()));
    }
    Ok(body)
}

fn fetch_once(
    t: &Target,
    dest: &Path,
    already: u64,
    max: u64,
    no_length_max: u64,
) -> Result<(u16, Option<u64>, u64), String> {
    let (mut stream, _) = connect(t, allow_plaintext(t), Duration::from_secs(10))
        .map_err(|e| format!("connect: {e}"))?;
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: xone\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        t.path,
        t.authority()
    );
    if already > 0 {
        req.push_str(&format!("Range: bytes={already}-\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|e| format!("request: {e}"))?;

    let (status, headers, body_prefix) = read_headers(&mut *stream)?;
    let is_chunked = chunked(&headers)?;
    // with chunked framing a Content-Length is not the body length (RFC 9112 6.3)
    let mut total = match (is_chunked, status) {
        (true, 200) => None,
        _ => content_total(&headers, status, already),
    };
    if already > 0 {
        let range = content_range(&headers);
        // a 206 that does not start at the end of the partial file cannot be appended, and a 416
        // whose total is not the partial size means the partial file is not this object: start
        // over without a Range
        let restart = match status {
            206 => range.map(|(start, _)| start) != Some(Some(already)),
            416 => range.and_then(|(_, total)| total) != Some(already),
            _ => false,
        };
        if restart {
            drop(stream);
            fs::remove_file(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
            return fetch_once(t, dest, 0, max, no_length_max);
        }
    }
    let mut file = if status == 206 && already > 0 {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(dest)
            .map_err(|e| format!("{}: {e}", dest.display()))?
    } else if status == 200 {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(dest)
            .map_err(|e| format!("{}: {e}", dest.display()))?
    } else if status == 416 && already > 0 {
        return Ok((status, Some(already), 0));
    } else {
        return Err(format!("unexpected HTTP status {status}"));
    };

    // the bytes this reply may add: the declared length, and what `max` leaves
    let start = if status == 206 { already } else { 0 };
    let limit = body_limit(total, start, max, no_length_max);
    let over = |written: u64| -> Result<(), String> {
        if written > limit {
            let _ = fs::remove_file(dest);
            return Err(format!(
                "download: the body is larger than {} (declared {}, limit {}); the partial file was removed",
                limit,
                total.map_or("no length".to_string(), |t| format!("{t} bytes")),
                if total.is_none() {
                    format!("{no_length_max} bytes without a declared length")
                } else if max == u64::MAX {
                    "none".to_string()
                } else {
                    format!("{max} bytes")
                }
            ));
        }
        Ok(())
    };
    let mut written = 0u64;
    let raw = io::Cursor::new(body_prefix).chain(&mut *stream);
    let mut body: Box<dyn Read + '_> = if is_chunked {
        Box::new(Chunked {
            r: BufReader::new(raw),
            left: 0,
        })
    } else {
        Box::new(raw)
    };
    let mut buf = [0u8; 64 * 1024];
    loop {
        match body.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                written += n as u64;
                over(written)?;
                file.write_all(&buf[..n])
                    .map_err(|e| format!("{}: {e}", dest.display()))?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("download: {e}")),
        }
    }
    file.sync_all()
        .map_err(|e| format!("{}: {e}", dest.display()))?;
    if is_chunked && total.is_none() {
        // `Chunked` ends only on the last chunk, so the body is complete
        total = Some(start + written);
    }
    Ok((status, total, written))
}

/// Whether the body is chunked. Any other transfer coding, and any content coding but identity,
/// is refused: the bytes written must be the file itself.
fn chunked(headers: &[(String, String)]) -> Result<bool, String> {
    let get = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_ascii_lowercase())
    };
    if let Some(ce) = get("content-encoding").filter(|v| v != "identity") {
        return Err(format!("response: unsupported Content-Encoding {ce}"));
    }
    match get("transfer-encoding") {
        None => Ok(false),
        Some(te) if te == "chunked" => Ok(true),
        Some(te) => Err(format!("response: unsupported Transfer-Encoding {te}")),
    }
}

/// An HTTP/1.1 chunked body. It reads `Ok(0)` only after the last (zero) chunk and its trailers;
/// a connection that closes before that is an error.
struct Chunked<R> {
    r: R,
    /// bytes left in the current chunk
    left: u64,
}

impl<R: BufRead> Chunked<R> {
    fn line(&mut self) -> io::Result<String> {
        let mut l = String::new();
        (&mut self.r).take(4096).read_line(&mut l)?;
        if !l.ends_with('\n') {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "chunked body cut or malformed",
            ));
        }
        Ok(l.trim_end().to_owned())
    }
}

impl<R: BufRead> Read for Chunked<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            let l = self.line()?;
            let size = l.split(';').next().unwrap_or_default().trim();
            self.left = u64::from_str_radix(size, 16).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, format!("bad chunk size {l:?}"))
            })?;
            if self.left == 0 {
                // trailers, up to the empty line
                for _ in 0..64 {
                    if self.line()?.is_empty() {
                        return Ok(0);
                    }
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many trailers",
                ));
            }
        }
        let max = out
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.r.read(&mut out[..max])?;
        if n == 0 && max > 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed inside a chunk",
            ));
        }
        self.left -= n as u64;
        if self.left == 0 && !self.line()?.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk data longer than its size",
            ));
        }
        Ok(n)
    }
}

/// The body bytes a reply may carry from byte `start` of the file: up to the declared file `total`
/// and to `max`, or without a declared length up to `no_length_max`.
fn body_limit(total: Option<u64>, start: u64, max: u64, no_length_max: u64) -> u64 {
    let room = max.saturating_sub(start);
    match total {
        Some(t) => t.saturating_sub(start).min(room),
        None => room.min(no_length_max.saturating_sub(start)),
    }
}

/// `Content-Range: bytes start-end/total` (or `bytes */total` on a 416): `(start, total)`, each
/// `None` when it is `*` or absent.
fn content_range(headers: &[(String, String)]) -> Option<(Option<u64>, Option<u64>)> {
    let v = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-range"))?
        .1
        .trim();
    let rest = v.strip_prefix("bytes")?.trim();
    let (span, total) = rest.split_once('/')?;
    let start = span
        .split_once('-')
        .and_then(|(a, _)| a.trim().parse().ok());
    Some((start, total.trim().parse().ok()))
}

fn content_total(headers: &[(String, String)], status: u16, already: u64) -> Option<u64> {
    if status == 206 {
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("content-range") {
                // bytes start-end/total or bytes start-end/*
                if let Some(total) = v.rsplit('/').next() {
                    if total != "*" {
                        return total.parse().ok();
                    }
                }
            }
        }
        return None;
    }
    if status == 200 {
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("content-length") {
                return v.parse().ok();
            }
        }
    }
    let _ = already;
    None
}

/// Status and body of a whole HTTP/1.1 reply already in memory (`Connection: close`), a chunked
/// body decoded. A transfer or content coding other than chunked or identity is an error.
pub(crate) fn reply_body(buf: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let mut r = buf;
    let (status, headers, mut rest) = read_headers(&mut r)?;
    rest.extend_from_slice(r);
    if !chunked(&headers)? {
        return Ok((status, rest));
    }
    let mut body = Vec::new();
    Chunked {
        r: BufReader::new(&*rest),
        left: 0,
    }
    .read_to_end(&mut body)
    .map_err(|e| format!("response: {e}"))?;
    Ok((status, body))
}

/// Status, headers and the body bytes read with them.
type Head = (u16, Vec<(String, String)>, Vec<u8>);

fn read_headers(stream: &mut dyn Read) -> Result<Head, String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream
            .read(&mut tmp)
            .map_err(|e| format!("response: {e}"))?;
        if n == 0 {
            return Err("response: connection closed before headers".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 64 * 1024 {
            return Err("response: headers too large".into());
        }
        if let Some(pos) = find_header_end(&buf) {
            let (head, rest) = buf.split_at(pos + 4);
            let text = std::str::from_utf8(head).map_err(|_| "response: headers are not UTF-8")?;
            let mut lines = text.split("\r\n");
            let status_line = lines.next().ok_or("response: empty status line")?;
            let status: u16 = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| format!("response: bad status line {status_line:?}"))?;
            let mut headers = Vec::new();
            for line in lines {
                if line.is_empty() {
                    continue;
                }
                if let Some((k, v)) = line.split_once(':') {
                    headers.push((k.trim().to_owned(), v.trim().to_owned()));
                }
            }
            return Ok((status, headers, rest.to_vec()));
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};

    /// One connection answered with `head` and `body` as given.
    fn serve_raw(head: String, body: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b);
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&body);
            }
        });
        format!("http://127.0.0.1:{port}/f")
    }

    #[test]
    fn a_chunked_reply_is_decoded_and_a_cut_one_is_refused() {
        let dir = tmp();
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
        let url = serve_raw(
            chunked.into(),
            b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec(),
        );
        let dest = dir.join("chunked");
        assert_eq!(download(&url, &dest, None).unwrap(), 11);
        assert_eq!(fs::read(&dest).unwrap(), b"hello world");
        // closed before the last chunk
        let url = serve_raw(chunked.into(), b"5\r\nhello\r\n6\r\n wo".to_vec());
        let dest = dir.join("cut");
        assert!(download(&url, &dest, None).is_err());
        // a compressed body is not what was asked for
        let url = serve_raw(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 5\r\n\r\n".into(),
            b"hello".to_vec(),
        );
        let err = download(&url, &dir.join("gz"), None).unwrap_err();
        assert!(err.contains("Content-Encoding"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_long_reply_body_in_memory_is_kept_whole() {
        let body = vec![b'x'; 4000];
        let mut plain = b"HTTP/1.1 200 OK\r\nContent-Length: 4000\r\n\r\n".to_vec();
        plain.extend_from_slice(&body);
        assert_eq!(reply_body(&plain).unwrap(), (200, body.clone()));
        let mut ch = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        ch.extend_from_slice(b"fa0\r\n");
        ch.extend_from_slice(&body);
        ch.extend_from_slice(b"\r\n0\r\n\r\n");
        assert_eq!(reply_body(&ch).unwrap(), (200, body));
    }

    #[test]
    fn a_reply_without_a_length_needs_a_checksum() {
        let dir = tmp();
        let head = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
        let url = serve_raw(head.into(), b"abcd".to_vec());
        let dest = dir.join("nolen");
        let err = download(&url, &dest, None).unwrap_err();
        assert!(err.contains("no length"), "{err}");
        assert!(!dest.exists());
        let url = serve_raw(head.into(), b"abcd".to_vec());
        assert_eq!(download(&url, &dest, Some(&sum_of(b"abcd"))).unwrap(), 4);
        let _ = fs::remove_dir_all(&dir);
    }

    /// without a declared length the per-kind maximum applies; with one, only `max`.
    #[test]
    fn audit_gap1332_no_length_replies_stop_at_the_kind_maximum() {
        assert_eq!(body_limit(None, 0, u64::MAX, 4096), 4096);
        assert_eq!(body_limit(None, 1000, u64::MAX, 4096), 3096);
        assert_eq!(body_limit(Some(1 << 40), 0, u64::MAX, 4096), 1 << 40);
        assert!(Kind::Listing.default_max() < Kind::Era.default_max());
        assert!(Kind::Era.default_max() < Kind::Snapshot.default_max());

        let dir = tmp();
        let url = serve_raw(
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".into(),
            vec![b'a'; 100_000],
        );
        let dest = dir.join("nolen");
        let err = download_kind(&url, &dest, None, 4096).unwrap_err();
        assert!(err.contains("without a declared length"), "{err}");
        assert!(!dest.exists());

        // a declared length above the no-length maximum is still downloaded
        let url = serve_raw(
            "HTTP/1.1 200 OK\r\nContent-Length: 10000\r\nConnection: close\r\n\r\n".into(),
            vec![b'b'; 10_000],
        );
        let dest = dir.join("declared");
        assert_eq!(download_kind(&url, &dest, None, 4096).unwrap(), 10_000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_gap1328_downloads_stop_at_the_declared_length_and_the_maximum() {
        assert_eq!(body_limit(Some(10), 0, u64::MAX, u64::MAX), 10);
        assert_eq!(body_limit(Some(100), 40, u64::MAX, u64::MAX), 60);
        assert_eq!(body_limit(None, 0, 1000, 1000), 1000);
        assert_eq!(body_limit(Some(5000), 0, 1000, 1000), 1000);
        assert_eq!(body_limit(None, 0, u64::MAX, u64::MAX), u64::MAX);

        let dir = tmp();
        // more than the declared Content-Length
        let url = serve_raw(
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n".into(),
            vec![b'a'; 100_000],
        );
        let dest = dir.join("long");
        let err = download(&url, &dest, None).unwrap_err();
        assert!(err.contains("larger than 10"), "{err}");
        assert!(!dest.exists(), "the partial file must be removed");

        // no declared length, above the maximum
        let url = serve_raw(
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".into(),
            vec![b'a'; 100_000],
        );
        let dest = dir.join("nolen");
        let err = download_max(&url, &dest, None, 4096).unwrap_err();
        assert!(err.contains("larger than 4096"), "{err}");
        assert!(!dest.exists());

        // an honest reply inside both limits
        let url = serve_raw(
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n".into(),
            b"hello".to_vec(),
        );
        let dest = dir.join("ok");
        assert_eq!(download_max(&url, &dest, None, 4096).unwrap(), 5);
        assert_eq!(fs::read(&dest).unwrap(), b"hello");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fetch_range_needs_a_206_from_the_asked_byte_and_the_exact_length() {
        let ok = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-7/10\r\nConnection: close\r\n\r\n";
        let url = serve_raw(ok.into(), b"abcd".to_vec());
        assert_eq!(fetch_range(&url, 4, 4).unwrap(), b"abcd");
        let url = serve_raw(ok.into(), b"abcde".to_vec());
        assert!(fetch_range(&url, 4, 4).unwrap_err().contains("wanted 4"));
        let url = serve_raw(ok.into(), b"ab".to_vec());
        assert!(fetch_range(&url, 4, 4).is_err());
        // a server that ignores Range answers 200
        let url = serve_raw(
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n".into(),
            b"abcd".to_vec(),
        );
        assert!(fetch_range(&url, 4, 4).unwrap_err().contains("206"));
    }

    fn tmp() -> std::path::PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "xone-fetch-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// Serve `body`. If `drop_after` is set, close the first connection after that many body
    /// bytes (still advertising the full Content-Length). Later connections honour Range.
    fn serve(body: &'static [u8], drop_after: Option<usize>) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://127.0.0.1:{}", addr.port());
        let handle = thread::spawn(move || {
            let mut first = true;
            // Two connections are enough for the resume test; a third is harmless.
            for _ in 0..4 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let mut range_start = 0usize;
                for line in req.lines() {
                    if let Some(r) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
                        if let Some((a, _)) = r.split_once('-') {
                            range_start = a.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let slice = if range_start >= body.len() {
                    &[][..]
                } else {
                    &body[range_start..]
                };
                let (status, extra, send) = if range_start > 0 {
                    (
                        "206 Partial Content",
                        format!(
                            "Content-Range: bytes {range_start}-{}/{}\r\n",
                            body.len() - 1,
                            body.len()
                        ),
                        slice,
                    )
                } else {
                    ("200 OK", String::new(), body)
                };
                let cut = if first {
                    first = false;
                    drop_after.map(|n| n.min(send.len())).unwrap_or(send.len())
                } else {
                    send.len()
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
                    if range_start > 0 {
                        slice.len()
                    } else {
                        body.len()
                    }
                );
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&send[..cut]);
                let _ = s.flush();
                // drop socket
            }
        });
        (url, handle)
    }

    #[test]
    fn wrong_checksum_is_refused() {
        let dir = tmp();
        let body: &[u8] = b"xone-snapshot-fixture-body";
        let (url, _h) = serve(body, None);
        let dest = dir.join("snap.bin");
        let wrong = Checksum::parse(
            "sha256:0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let err = download(&url, &dest, Some(&wrong)).unwrap_err();
        assert!(err.contains("checksum mismatch"), "{err}");
        // the refused file is removed, so a rerun downloads it again instead of resuming
        assert!(err.contains("removed"), "{err}");
        assert!(!dest.exists());
        let err = download(&url, &dest, Some(&wrong)).unwrap_err();
        assert!(err.contains("checksum mismatch"), "{err}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn interrupted_download_resumes_and_matches_checksum() {
        let dir = tmp();
        let body: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz-resume-me-please";
        let want = {
            let mut h = Sha256::new();
            h.update(body);
            Checksum(h.finalize().into())
        };
        let (url, _h) = serve(body, Some(16));
        let dest = dir.join("snap.bin");
        let err = download(&url, &dest, Some(&want)).unwrap_err();
        assert!(
            err.contains("interrupted") || err.contains("checksum"),
            "first pass should stop short: {err}"
        );
        let partial = dest.metadata().unwrap().len();
        assert!(
            partial > 0 && partial < body.len() as u64,
            "partial={partial}"
        );
        // resume
        let n = download(&url, &dest, Some(&want)).unwrap();
        assert!(n > 0, "resumed write was empty");
        assert_eq!(dest.metadata().unwrap().len(), body.len() as u64);
        assert_eq!(Checksum::of_path(&dest).unwrap(), want);
        fs::remove_dir_all(&dir).ok();
    }

    /// Answers a request with a Range by `range_reply` (status line and headers), and one without a
    /// Range by 200 and the whole body.
    fn serve_ranged(body: &'static [u8], range_reply: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let ranged = String::from_utf8_lossy(&buf[..n])
                    .to_ascii_lowercase()
                    .contains("range: bytes=");
                let reply = if ranged {
                    range_reply.clone()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                };
                let _ = s.write_all(reply.as_bytes());
                if !ranged || reply.starts_with("HTTP/1.1 206") {
                    let _ = s.write_all(body);
                }
            }
        });
        url
    }

    fn sum_of(body: &[u8]) -> Checksum {
        let mut h = Sha256::new();
        h.update(body);
        Checksum(h.finalize().into())
    }

    #[test]
    fn a_206_at_another_offset_restarts_from_zero() {
        let dir = tmp();
        let body: &[u8] = b"xone-snapshot-fixture-body";
        let url = serve_ranged(
            body,
            format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len() - 1,
                body.len(),
                body.len()
            ),
        );
        let dest = dir.join("snap.bin");
        fs::write(&dest, b"stale").unwrap();
        download(&url, &dest, Some(&sum_of(body))).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), body);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_416_for_another_size_restarts_from_zero() {
        let dir = tmp();
        let body: &[u8] = b"xone-snapshot-fixture-body";
        let url = serve_ranged(
            body,
            format!(
                "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                body.len()
            ),
        );
        let dest = dir.join("snap.bin");
        fs::write(&dest, b"a partial file of some other, longer object").unwrap();
        download(&url, &dest, Some(&sum_of(body))).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), body);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn non_loopback_http_is_refused() {
        let dir = tmp();
        let err = download("http://example.com/snap", &dir.join("x"), None).unwrap_err();
        assert!(
            err.contains("https://") || err.contains("loopback"),
            "{err}"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn checksum_parse_accepts_sha256_prefix() {
        let c = Checksum::parse(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap();
        assert_eq!(c.0[0], 0xaa);
        assert!(Checksum::parse("sha256:zz").is_err());
        assert!(Checksum::parse("md5:ab").is_err());
    }

    proptest::proptest! {
        /// Property: for any declared length, start, maximum and no-length
        /// maximum the body limit never exceeds the declared remainder, the maximum, or the
        /// no-length maximum when nothing is declared.
        #[test]
        fn prop_body_limit_never_exceeds_a_declared_or_kind_cap(
            total in proptest::option::of(proptest::prelude::any::<u64>()),
            start in proptest::prelude::any::<u64>(),
            max in proptest::prelude::any::<u64>(),
            nl in proptest::prelude::any::<u64>(),
        ) {
            let l = body_limit(total, start, max, nl);
            proptest::prop_assert!(l <= max.saturating_sub(start));
            match total {
                Some(t) => proptest::prop_assert!(l <= t.saturating_sub(start)),
                None => proptest::prop_assert!(l <= nl.saturating_sub(start)),
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(24))]
        /// Property over a loopback server: a generated declared length, real
        /// byte count and maximum. A file is kept only when it holds exactly the declared (or,
        /// with none declared, the real) bytes and is within the maximum; nothing larger lands.
        #[test]
        fn prop_download_never_keeps_more_than_the_declared_length_or_the_maximum(
            declared in proptest::option::of(0usize..3000),
            real in 0usize..3000,
            max in 1u64..3000,
        ) {
            let dir = tmp();
            let head = match declared {
                Some(d) => format!("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n"),
                None => "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_owned(),
            };
            let url = serve_raw(head, vec![b'x'; real]);
            let dest = dir.join("f");
            let r = download_max(&url, &dest, None, max);
            if let Ok(n) = r {
                proptest::prop_assert!(n <= max);
                proptest::prop_assert!(declared.is_none_or(|d| n == d as u64));
                proptest::prop_assert_eq!(fs::metadata(&dest).unwrap().len(), n);
            }
            // an over-long body or one above the maximum is refused and leaves no file
            if real as u64 > max || declared.is_some_and(|d| real > d) {
                proptest::prop_assert!(r.is_err());
                proptest::prop_assert!(!dest.exists());
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
