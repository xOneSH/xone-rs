//! RFC 7692 `permessage-deflate` WebSocket compression behind `--ws.compression`.
//!
//! Only negotiates `server_no_context_takeover; client_no_context_takeover`, so idle connections
//! carry zero compression state and active decompression is strictly bounded by `max_bytes`.

use std::io::Cursor;

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use hyper::body::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::tungstenite::protocol::frame::{
    coding::{CloseCode, Control, Data, OpCode},
    CloseFrame, Frame, FrameHeader,
};

fn apply_mask(buf: &mut [u8], mask: [u8; 4]) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
}

/// Minimum outbound message size before compression is attempted (RFC 7692: > 1 KiB).
pub(crate) const MIN_COMPRESS_BYTES: usize = 1024;
const TRAILER: [u8; 4] = [0x00, 0x00, 0xff, 0xff];

/// Negotiate `permessage-deflate` from `Sec-WebSocket-Extensions` headers.
///
/// Always picks `server_no_context_takeover; client_no_context_takeover` so per-connection memory
/// stays bounded. Rejects offers with unknown/duplicate parameters or `server_max_window_bits < 15`
/// because the pure-Rust `flate2` (`miniz_oxide`) backend compresses with a 15-bit LZ77 window.
pub(crate) fn negotiate_permessage_deflate(headers: &hyper::HeaderMap) -> Option<String> {
    for val in headers.get_all("sec-websocket-extensions") {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for offer in raw.split(',') {
            if let Some(reply) = parse_offer(offer) {
                return Some(reply);
            }
        }
    }
    None
}

fn parse_offer(offer: &str) -> Option<String> {
    let mut parts = offer.split(';').map(str::trim).filter(|s| !s.is_empty());
    let name = parts.next()?;
    if !name.eq_ignore_ascii_case("permessage-deflate") {
        return None;
    }
    let mut seen_snc = false;
    let mut seen_cnc = false;
    let mut seen_smw = false;
    let mut seen_cmw = false;
    let mut client_window: Option<u8> = None;

    for param in parts {
        let (k, v) = match param.split_once('=') {
            Some((k, v)) => (k.trim(), Some(unquote(v.trim()))),
            None => (param, None),
        };
        if k.eq_ignore_ascii_case("server_no_context_takeover") {
            if seen_snc || v.is_some() {
                return None;
            }
            seen_snc = true;
        } else if k.eq_ignore_ascii_case("client_no_context_takeover") {
            if seen_cnc || v.is_some() {
                return None;
            }
            seen_cnc = true;
        } else if k.eq_ignore_ascii_case("server_max_window_bits") {
            let bits = v.and_then(parse_window_bits)?;
            if seen_smw || bits != 15 {
                return None;
            }
            seen_smw = true;
        } else if k.eq_ignore_ascii_case("client_max_window_bits") {
            if seen_cmw {
                return None;
            }
            seen_cmw = true;
            if let Some(val) = v {
                client_window = Some(parse_window_bits(val)?);
            }
        } else {
            return None;
        }
    }

    let mut reply =
        String::from("permessage-deflate; server_no_context_takeover; client_no_context_takeover");
    if let Some(bits) = client_window {
        use std::fmt::Write;
        let _ = write!(reply, "; client_max_window_bits={bits}");
    }
    Some(reply)
}

fn unquote(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(s)
}

fn parse_window_bits(s: &str) -> Option<u8> {
    let n: u8 = s.parse().ok()?;
    (8..=15).contains(&n).then_some(n)
}

/// Raw-deflate compress `input` per RFC 7692 §7.2.1; returns `None` if it does not shrink.
pub(crate) fn compress_message(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() <= MIN_COMPRESS_BYTES {
        return None;
    }
    let total_target = u64::try_from(input.len()).ok()?;
    let mut comp = Compress::new(Compression::fast(), false);
    let mut out = Vec::with_capacity(input.len());
    loop {
        let consumed = usize::try_from(comp.total_in()).ok()?;
        if out.len() == out.capacity() {
            out.reserve(1024);
        }
        let status = comp
            .compress_vec(&input[consumed..], &mut out, FlushCompress::Sync)
            .ok()?;
        match status {
            Status::StreamEnd => break,
            Status::Ok => {
                if comp.total_in() == total_target && out.len() < out.capacity() {
                    break;
                }
            }
            Status::BufError => {
                if comp.total_in() == total_target && out.len() < out.capacity() {
                    break;
                }
                out.reserve(1024);
            }
        }
        if out.len() >= input.len() + TRAILER.len() {
            return None;
        }
    }
    let stripped = out.strip_suffix(&TRAILER)?;
    (stripped.len() < input.len()).then(|| stripped.to_vec())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecompressError {
    TooBig,
    Corrupt,
}

/// Raw-deflate decompress `input` per RFC 7692 §7.2.2, capping output at `max_bytes`.
pub(crate) fn decompress_message(
    input: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, DecompressError> {
    let mut decomp = Decompress::new(false);
    let mut out = Vec::with_capacity(input.len().saturating_mul(2).min(max_bytes).min(64 * 1024));
    feed_inflate(
        &mut decomp,
        input,
        FlushDecompress::None,
        max_bytes,
        &mut out,
    )?;
    feed_inflate(
        &mut decomp,
        &TRAILER,
        FlushDecompress::Sync,
        max_bytes,
        &mut out,
    )?;
    Ok(out)
}

fn feed_inflate(
    decomp: &mut Decompress,
    src: &[u8],
    flush: FlushDecompress,
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<(), DecompressError> {
    let start_in = decomp.total_in();
    let src_len = u64::try_from(src.len()).map_err(|_| DecompressError::TooBig)?;
    let target_in = start_in.saturating_add(src_len);
    loop {
        let offset = usize::try_from(decomp.total_in().saturating_sub(start_in))
            .map_err(|_| DecompressError::Corrupt)?;
        if out.len() == out.capacity() {
            let room = max_bytes.saturating_add(1).saturating_sub(out.len());
            if room == 0 {
                return Err(DecompressError::TooBig);
            }
            out.reserve(room.min(16 * 1024));
        }
        let before_in = decomp.total_in();
        let before_out = out.len();
        let status = decomp
            .decompress_vec(&src[offset..], out, flush)
            .map_err(|_| DecompressError::Corrupt)?;
        if out.len() > max_bytes {
            return Err(DecompressError::TooBig);
        }
        match status {
            Status::StreamEnd => return Ok(()),
            Status::Ok => {
                if decomp.total_in() == target_in && out.len() < out.capacity() {
                    return Ok(());
                }
            }
            Status::BufError => {
                if decomp.total_in() == target_in && out.len() < out.capacity() {
                    return Ok(());
                }
                if decomp.total_in() == before_in
                    && out.len() == before_out
                    && out.len() < out.capacity()
                {
                    return Err(DecompressError::Corrupt);
                }
            }
        }
    }
}

pub(crate) enum WsIn {
    Text(String),
    Ping(Bytes),
    Pong,
    Close,
}

pub(crate) enum FrameErr {
    TooBig,
    Protocol,
    Io,
}

pub(crate) struct DeflateReader<R> {
    reader: R,
    buf: Vec<u8>,
    max_bytes: usize,
    frag: Option<(Data, bool, Vec<u8>)>,
}

impl<R: AsyncRead + Unpin> DeflateReader<R> {
    pub(crate) fn new(reader: R, max_bytes: usize) -> Self {
        Self {
            reader,
            buf: Vec::with_capacity(4096),
            max_bytes,
            frag: None,
        }
    }

    pub(crate) async fn next_message(&mut self) -> Result<Option<WsIn>, FrameErr> {
        loop {
            let Some((hdr, payload)) = self.read_frame().await? else {
                return if self.frag.is_some() {
                    Err(FrameErr::Protocol)
                } else {
                    Ok(None)
                };
            };
            if hdr.rsv2 || hdr.rsv3 {
                return Err(FrameErr::Protocol);
            }
            match hdr.opcode {
                OpCode::Control(ctrl) => {
                    if !hdr.is_final || hdr.rsv1 || payload.len() > 125 {
                        return Err(FrameErr::Protocol);
                    }
                    match ctrl {
                        Control::Ping => return Ok(Some(WsIn::Ping(payload))),
                        Control::Pong => return Ok(Some(WsIn::Pong)),
                        Control::Close => return Ok(Some(WsIn::Close)),
                        Control::Reserved(_) => return Err(FrameErr::Protocol),
                    }
                }
                OpCode::Data(Data::Continue) => {
                    if hdr.rsv1 {
                        return Err(FrameErr::Protocol);
                    }
                    let Some((_, _, acc)) = self.frag.as_mut() else {
                        return Err(FrameErr::Protocol);
                    };
                    if acc.len().saturating_add(payload.len()) > self.max_bytes {
                        return Err(FrameErr::TooBig);
                    }
                    acc.extend_from_slice(&payload);
                    if hdr.is_final {
                        let Some((kind, rsv1, raw)) = self.frag.take() else {
                            return Err(FrameErr::Protocol);
                        };
                        if let Some(msg) = self.finish_data(kind, rsv1, &raw)? {
                            return Ok(Some(msg));
                        }
                    }
                }
                OpCode::Data(kind @ (Data::Text | Data::Binary)) => {
                    if self.frag.is_some() {
                        return Err(FrameErr::Protocol);
                    }
                    if hdr.is_final {
                        if let Some(msg) = self.finish_data(kind, hdr.rsv1, &payload)? {
                            return Ok(Some(msg));
                        }
                    } else {
                        self.frag = Some((kind, hdr.rsv1, payload.to_vec()));
                    }
                }
                OpCode::Data(Data::Reserved(_)) => return Err(FrameErr::Protocol),
            }
        }
    }

    fn finish_data(&self, kind: Data, rsv1: bool, raw: &[u8]) -> Result<Option<WsIn>, FrameErr> {
        let bytes = if rsv1 {
            decompress_message(raw, self.max_bytes).map_err(|e| match e {
                DecompressError::TooBig => FrameErr::TooBig,
                DecompressError::Corrupt => FrameErr::Protocol,
            })?
        } else {
            raw.to_vec()
        };
        match kind {
            // geth reads JSON from text and binary messages alike (gorilla `ReadJSON`)
            Data::Text | Data::Binary => {
                let text = String::from_utf8(bytes).map_err(|_| FrameErr::Protocol)?;
                Ok(Some(WsIn::Text(text)))
            }
            _ => Err(FrameErr::Protocol),
        }
    }

    async fn read_frame(&mut self) -> Result<Option<(FrameHeader, Bytes)>, FrameErr> {
        let (hdr, len) = loop {
            let mut cur = Cursor::new(&self.buf[..]);
            match FrameHeader::parse(&mut cur) {
                Ok(Some((hdr, len))) => {
                    let hdr_len =
                        usize::try_from(cur.position()).map_err(|_| FrameErr::Protocol)?;
                    let max_u64 = u64::try_from(self.max_bytes).unwrap_or(u64::MAX);
                    if len > max_u64 {
                        return Err(FrameErr::TooBig);
                    }
                    let len = usize::try_from(len).map_err(|_| FrameErr::TooBig)?;
                    self.buf.drain(..hdr_len);
                    break (hdr, len);
                }
                Ok(None) => {
                    let n = self
                        .reader
                        .read_buf(&mut self.buf)
                        .await
                        .map_err(|_| FrameErr::Io)?;
                    if n == 0 {
                        return if self.buf.is_empty() {
                            Ok(None)
                        } else {
                            Err(FrameErr::Protocol)
                        };
                    }
                }
                Err(_) => return Err(FrameErr::Protocol),
            }
        };
        while self.buf.len() < len {
            let n = self
                .reader
                .read_buf(&mut self.buf)
                .await
                .map_err(|_| FrameErr::Io)?;
            if n == 0 {
                return Err(FrameErr::Protocol);
            }
        }
        let mut payload: Vec<u8> = self.buf.drain(..len).collect();
        let Some(mask) = hdr.mask else {
            return Err(FrameErr::Protocol);
        };
        apply_mask(&mut payload, mask);
        Ok(Some((hdr, Bytes::from(payload))))
    }
}

pub(crate) struct DeflateWriter<W> {
    writer: W,
}

impl<W: AsyncWrite + Unpin> DeflateWriter<W> {
    pub(crate) fn new(writer: W) -> Self {
        Self { writer }
    }

    pub(crate) async fn send_text(&mut self, text: String) -> std::io::Result<()> {
        let frame = match compress_message(text.as_bytes()) {
            Some(compressed) => {
                let mut f = Frame::message(compressed, OpCode::Data(Data::Text), true);
                f.header_mut().rsv1 = true;
                f
            }
            None => Frame::message(text.into_bytes(), OpCode::Data(Data::Text), true),
        };
        self.write_frame(frame).await
    }

    pub(crate) async fn send_ping(&mut self) -> std::io::Result<()> {
        self.write_frame(Frame::ping(Bytes::new())).await
    }

    pub(crate) async fn send_pong(&mut self, payload: Bytes) -> std::io::Result<()> {
        self.write_frame(Frame::pong(payload)).await
    }

    pub(crate) async fn send_close(&mut self, close: Option<CloseFrame>) -> std::io::Result<()> {
        self.write_frame(Frame::close(close)).await?;
        self.writer.flush().await
    }

    pub(crate) fn close_protocol_err() -> CloseFrame {
        CloseFrame {
            code: CloseCode::Protocol,
            reason: "protocol error".into(),
        }
    }

    pub(crate) fn close_size_err() -> CloseFrame {
        CloseFrame {
            code: CloseCode::Size,
            reason: "message too big".into(),
        }
    }

    async fn write_frame(&mut self, frame: Frame) -> std::io::Result<()> {
        let mut out = Vec::with_capacity(frame.len() + 16);
        frame
            .format(&mut out)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.writer.write_all(&out).await?;
        self.writer.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiate_accepts_basic_and_rejects_bad_offers() {
        let mut h = hyper::HeaderMap::new();
        h.insert(
            "sec-websocket-extensions",
            "foo; bar, permessage-deflate; client_max_window_bits"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            negotiate_permessage_deflate(&h).as_deref(),
            Some("permessage-deflate; server_no_context_takeover; client_no_context_takeover")
        );

        let mut small_srv = hyper::HeaderMap::new();
        small_srv.insert(
            "sec-websocket-extensions",
            "permessage-deflate; server_max_window_bits=12"
                .parse()
                .unwrap(),
        );
        assert_eq!(negotiate_permessage_deflate(&small_srv), None);

        let mut ok_client_win = hyper::HeaderMap::new();
        ok_client_win.insert(
            "sec-websocket-extensions",
            "permessage-deflate; client_max_window_bits=11"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            negotiate_permessage_deflate(&ok_client_win).as_deref(),
            Some(
                "permessage-deflate; server_no_context_takeover; client_no_context_takeover; client_max_window_bits=11"
            )
        );
    }

    #[test]
    fn compress_skips_small_and_roundtrips_large() {
        assert!(compress_message(b"{\"id\":1}").is_none());
        let big = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x".to_string()
            + &"ab".repeat(1200)
            + "\"}";
        let compressed = compress_message(big.as_bytes()).expect("should compress");
        assert!(compressed.len() < big.len());
        let back = decompress_message(&compressed, big.len()).expect("roundtrip");
        assert_eq!(back, big.as_bytes());
    }

    #[test]
    fn decompress_enforces_max_bytes_against_deflate_bomb() {
        let big = vec![b'A'; 32 * 1024];
        let compressed = compress_message(&big).expect("compressible");
        assert!(compressed.len() < 512);
        assert_eq!(
            decompress_message(&compressed, 4096),
            Err(DecompressError::TooBig)
        );
    }
}
