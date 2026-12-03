//! Peer-to-peer snapshot distribution, slice 1: a BEP-3 metainfo (`.torrent`) with
//! BEP-19 web seeds for one snapshot file, and a download that reads the web seeds with HTTP
//! `Range` requests. Every piece is checked against its SHA-1 before it is written, and a piece
//! that fails is refused. SHA-1 here is the BitTorrent piece format only; the snapshot's own
//! SHA-256 checks and pins still decide whether it is installed.
//!
//! Slice 2 adds BitTorrent peers as a second source: an HTTP tracker announce (BEP-3, compact
//! peer list BEP-23) and the peer wire protocol (BEP-3), download only. A missing piece comes
//! from whichever source has it; a peer that sends a bad piece is banned and the piece is
//! fetched elsewhere.
//!
//! Slice 3 adds seeding ([`seed`]): upload of a verified local file to BEP-3 peers with an
//! unchoke limit, a connection limit and per-peer and global rate limits. DHT and info-hashes in
//! the signed manifest are not here.

use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

use sha1::{Digest, Sha1};

/// The largest piece a metainfo may declare (a piece is held in memory).
pub const MAX_PIECE: u64 = 64 << 20;
pub const DEFAULT_PIECE: u64 = 4 << 20;

/// A bencode value (BEP-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Val {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<Val>),
    Dict(BTreeMap<Vec<u8>, Val>),
}

impl Val {
    fn s(s: &str) -> Self {
        Self::Bytes(s.as_bytes().to_vec())
    }
}

/// Bencode `v`. Dictionary keys come out sorted, as BEP-3 requires.
pub fn encode(v: &Val, out: &mut Vec<u8>) {
    match v {
        Val::Int(i) => out.extend_from_slice(format!("i{i}e").as_bytes()),
        Val::Bytes(b) => {
            out.extend_from_slice(format!("{}:", b.len()).as_bytes());
            out.extend_from_slice(b);
        }
        Val::List(l) => {
            out.push(b'l');
            l.iter().for_each(|x| encode(x, out));
            out.push(b'e');
        }
        Val::Dict(d) => {
            out.push(b'd');
            for (k, x) in d {
                encode(&Val::Bytes(k.clone()), out);
                encode(x, out);
            }
            out.push(b'e');
        }
    }
}

/// Decode one bencode value; the whole input must be used.
pub fn decode(b: &[u8]) -> Result<Val, String> {
    let (v, n) = dec(b, 0)?;
    if n != b.len() {
        return Err("bencode: trailing bytes".into());
    }
    Ok(v)
}

fn dec(b: &[u8], depth: u32) -> Result<(Val, usize), String> {
    if depth > 16 {
        return Err("bencode: nested too deep".into());
    }
    let bad = || "bencode: malformed".to_owned();
    match *b.first().ok_or_else(bad)? {
        b'i' => {
            let e = b.iter().position(|c| *c == b'e').ok_or_else(bad)?;
            let n = std::str::from_utf8(&b[1..e])
                .map_err(|_| bad())?
                .parse()
                .map_err(|_| bad())?;
            Ok((Val::Int(n), e + 1))
        }
        b'l' | b'd' => {
            let dict = b[0] == b'd';
            let (mut i, mut items) = (1, Vec::new());
            while *b.get(i).ok_or_else(bad)? != b'e' {
                let (v, n) = dec(&b[i..], depth + 1)?;
                items.push(v);
                i += n;
            }
            if !dict {
                return Ok((Val::List(items), i + 1));
            }
            let mut d = BTreeMap::new();
            for kv in items.chunks(2) {
                match kv {
                    [Val::Bytes(k), v] => d.insert(k.clone(), v.clone()),
                    _ => return Err(bad()),
                };
            }
            Ok((Val::Dict(d), i + 1))
        }
        b'0'..=b'9' => {
            let c = b.iter().position(|c| *c == b':').ok_or_else(bad)?;
            let n: usize = std::str::from_utf8(&b[..c])
                .map_err(|_| bad())?
                .parse()
                .map_err(|_| bad())?;
            let end = (c + 1)
                .checked_add(n)
                .filter(|e| *e <= b.len())
                .ok_or_else(bad)?;
            Ok((Val::Bytes(b[c + 1..end].to_vec()), end))
        }
        _ => Err(bad()),
    }
}

fn sha1(b: &[u8]) -> [u8; 20] {
    Sha1::digest(b).into()
}

/// A single-file metainfo, parsed and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Torrent {
    pub name: String,
    pub length: u64,
    pub piece_len: u64,
    pub pieces: Vec<[u8; 20]>,
    /// BEP-19 `url-list`: each URL serves the whole file.
    pub webseeds: Vec<String>,
    /// `announce` and `announce-list` (BEP-12) tracker URLs, in file order, without repeats.
    pub trackers: Vec<String>,
    pub info_hash: [u8; 20],
}

/// Build a single-file `.torrent` for `file`, with `webseeds` as BEP-19 `url-list`. A URL that
/// ends in `/` gets the file name appended.
pub fn make(file: &Path, piece_len: u64, webseeds: &[String]) -> Result<Vec<u8>, String> {
    if piece_len == 0 || piece_len > MAX_PIECE {
        return Err(format!("piece length must be 1..={MAX_PIECE}"));
    }
    if webseeds.is_empty() {
        return Err("at least one web seed URL is required".into());
    }
    let name = file
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| {
            n.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        })
        .ok_or("file name must be ASCII letters, digits, '.', '_' or '-'")?;
    let mut f = File::open(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let (mut pieces, mut length) = (Vec::new(), 0u64);
    let mut buf = vec![0u8; piece_len as usize];
    loop {
        let mut n = 0;
        while n < buf.len() {
            match f.read(&mut buf[n..]).map_err(|e| e.to_string())? {
                0 => break,
                k => n += k,
            }
        }
        if n == 0 {
            break;
        }
        pieces.extend_from_slice(&sha1(&buf[..n]));
        length += n as u64;
    }
    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), Val::Int(length as i64));
    info.insert(b"name".to_vec(), Val::s(name));
    info.insert(b"piece length".to_vec(), Val::Int(piece_len as i64));
    info.insert(b"pieces".to_vec(), Val::Bytes(pieces));
    let urls = webseeds
        .iter()
        .map(|u| {
            Val::s(&if u.ends_with('/') {
                format!("{u}{name}")
            } else {
                u.clone()
            })
        })
        .collect();
    let mut top = BTreeMap::new();
    top.insert(b"info".to_vec(), Val::Dict(info));
    top.insert(b"url-list".to_vec(), Val::List(urls));
    let mut out = Vec::new();
    encode(&Val::Dict(top), &mut out);
    Ok(out)
}

impl Torrent {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        let bad = |w: &str| format!("torrent: {w}");
        let top = match decode(raw)? {
            Val::Dict(d) => d,
            _ => return Err(bad("not a dictionary")),
        };
        let info = top.get(&b"info"[..]).ok_or_else(|| bad("no info"))?;
        let Val::Dict(i) = info else {
            return Err(bad("info is not a dictionary"));
        };
        if i.contains_key(&b"files"[..]) {
            return Err(bad("multi-file torrents are not supported"));
        }
        let int = |k: &str| match i.get(k.as_bytes()) {
            Some(Val::Int(n)) if *n >= 0 => Ok(*n as u64),
            _ => Err(bad(&format!("bad {k}"))),
        };
        let (length, piece_len) = (int("length")?, int("piece length")?);
        if piece_len == 0 || piece_len > MAX_PIECE {
            return Err(bad("piece length out of range"));
        }
        let (Some(Val::Bytes(name)), Some(Val::Bytes(ph))) =
            (i.get(&b"name"[..]), i.get(&b"pieces"[..]))
        else {
            return Err(bad("no name or pieces"));
        };
        if ph.len() % 20 != 0 || (ph.len() / 20) as u64 != length.div_ceil(piece_len) {
            return Err(bad("piece count does not match length"));
        }
        let mut webseeds = Vec::new();
        match top.get(&b"url-list"[..]) {
            Some(Val::List(l)) => l.iter().for_each(|u| {
                if let Val::Bytes(b) = u {
                    webseeds.extend(String::from_utf8(b.clone()));
                }
            }),
            Some(Val::Bytes(b)) => webseeds.extend(String::from_utf8(b.clone())),
            _ => {}
        }
        let mut trackers: Vec<String> = Vec::new();
        let mut add = |v: &Val| {
            if let Val::Bytes(b) = v {
                if let Ok(u) = String::from_utf8(b.clone()) {
                    if !trackers.contains(&u) {
                        trackers.push(u);
                    }
                }
            }
        };
        top.get(&b"announce"[..]).map(&mut add);
        if let Some(Val::List(tiers)) = top.get(&b"announce-list"[..]) {
            for tier in tiers {
                if let Val::List(l) = tier {
                    l.iter().for_each(&mut add);
                }
            }
        }
        let mut enc = Vec::new();
        // ponytail: re-encoded, equal to the original only for canonical input; the hash is shown, not trusted
        encode(info, &mut enc);
        Ok(Self {
            name: String::from_utf8_lossy(name).into_owned(),
            length,
            piece_len,
            pieces: ph.chunks(20).map(|c| c.try_into().unwrap()).collect(),
            webseeds,
            trackers,
            info_hash: sha1(&enc),
        })
    }

    pub fn info_hash_hex(&self) -> String {
        alloy_primitives::hex::encode(self.info_hash)
    }
}

// ---- tracker (BEP-3 announce, BEP-23 compact peers) ----

/// The announce URL for `t`: BEP-3 query with a compact reply requested (BEP-23).
pub fn announce_url(base: &str, t: &Torrent, peer_id: &[u8; 20]) -> String {
    announce_url_ex(base, t, peer_id, 6881, t.length, "started")
}

/// [`announce_url`] with the listen `port`, bytes `left` and `event` (`started`, `completed`, or
/// empty for a periodic announce).
pub fn announce_url_ex(
    base: &str,
    t: &Torrent,
    peer_id: &[u8; 20],
    port: u16,
    left: u64,
    event: &str,
) -> String {
    let pct = |b: &[u8]| {
        b.iter().fold(String::new(), |mut s, c| {
            if c.is_ascii_alphanumeric() || b"-._~".contains(c) {
                s.push(*c as char);
            } else {
                s.push_str(&format!("%{c:02X}"));
            }
            s
        })
    };
    format!(
        "{base}{}info_hash={}&peer_id={}&port={port}&uploaded=0&downloaded=0&left={left}&compact=1{}",
        if base.contains('?') { '&' } else { '?' },
        pct(&t.info_hash),
        pct(peer_id),
        if event.is_empty() { String::new() } else { format!("&event={event}") }
    )
}

/// Parse a tracker reply: `failure reason` is an error; `peers` is the BEP-23 compact string,
/// 6 bytes per peer (IPv4, port, both big-endian). The non-compact list form is refused.
pub fn parse_tracker(body: &[u8]) -> Result<Vec<SocketAddr>, String> {
    let Val::Dict(d) = decode(body)? else {
        return Err("tracker: reply is not a dictionary".into());
    };
    if let Some(Val::Bytes(r)) = d.get(&b"failure reason"[..]) {
        return Err(format!("tracker: {}", String::from_utf8_lossy(r)));
    }
    match d.get(&b"peers"[..]) {
        Some(Val::Bytes(p)) if p.len() % 6 == 0 => Ok(p
            .chunks(6)
            .map(|c| {
                SocketAddr::from((
                    Ipv4Addr::new(c[0], c[1], c[2], c[3]),
                    u16::from_be_bytes([c[4], c[5]]),
                ))
            })
            .filter(|a| a.port() != 0)
            .collect()),
        Some(Val::Bytes(_)) => Err("tracker: compact peers length is not a multiple of 6".into()),
        Some(_) => Err("tracker: non-compact peer list is not supported".into()),
        None => Ok(Vec::new()),
    }
}

/// A random peer id: `-XO0001-` and 12 random bytes (Azureus style).
pub fn peer_id() -> [u8; 20] {
    let mut id = [0u8; 20];
    id[..8].copy_from_slice(b"-XO0001-");
    let _ = getrandom::fill(&mut id[8..]);
    id
}

/// Peers from the trackers of `t` (at most 5 asked, 50 kept). The reply is read with the bounded
/// download helper into `staging`; a tracker that fails is reported on stderr and skipped.
pub fn tracker_peers(t: &Torrent, staging: &Path, id: &[u8; 20]) -> Vec<SocketAddr> {
    announce(t, staging, id, 6881, t.length, "started")
}

fn announce(
    t: &Torrent,
    staging: &Path,
    id: &[u8; 20],
    port: u16,
    left: u64,
    event: &str,
) -> Vec<SocketAddr> {
    let f = staging.join("announce.bin");
    let mut out: Vec<SocketAddr> = Vec::new();
    for base in t.trackers.iter().take(5) {
        let _ = fs::remove_file(&f); // the helper resumes an existing file
                                     // parse_tracker refuses a cut bencoded reply, so a close-delimited answer is fine
        let r = crate::fetch::download_self_checked(
            &announce_url_ex(base, t, id, port, left, event),
            &f,
            1 << 20,
        )
        .and_then(|_| fs::read(&f).map_err(|e| e.to_string()))
        .and_then(|b| parse_tracker(&b));
        match r {
            Ok(p) => p.into_iter().for_each(|a| {
                if !out.contains(&a) {
                    out.push(a)
                }
            }),
            Err(e) => eprintln!("xone: tracker {base}: {e}"),
        }
    }
    let _ = fs::remove_file(&f);
    out.truncate(50);
    out
}

// ---- peer wire protocol (BEP-3) ----

const BLOCK: u32 = 16384;
/// Requests in flight on one connection.
const PIPELINE: usize = 5;
/// Peer connections at once.
const MAX_PEERS: usize = 8;
const PSTR: &[u8; 19] = b"BitTorrent protocol";

/// The 68-byte handshake: `<pstrlen=19><pstr><8 reserved zero bytes><info_hash><peer_id>`.
pub fn handshake(info_hash: &[u8; 20], id: &[u8; 20]) -> [u8; 68] {
    let mut h = [0u8; 68];
    h[0] = 19;
    h[1..20].copy_from_slice(PSTR);
    h[28..48].copy_from_slice(info_hash);
    h[48..68].copy_from_slice(id);
    h
}

/// The info-hash and peer id of a handshake, or an error if it is not BEP-3.
pub fn parse_handshake(h: &[u8; 68]) -> Result<([u8; 20], [u8; 20]), String> {
    if h[0] != 19 || &h[1..20] != PSTR {
        return Err("peer: not a BitTorrent handshake".into());
    }
    Ok((h[28..48].try_into().unwrap(), h[48..68].try_into().unwrap()))
}

/// A peer wire message: `<length u32 BE><id u8><payload>`; length 0 is a keep-alive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    KeepAlive,
    Choke,
    Unchoke,
    Interested,
    NotInterested,
    Have(u32),
    Bitfield(Vec<u8>),
    Request(u32, u32, u32),
    Piece(u32, u32, Vec<u8>),
    /// Cancel (8), port (9), extension (20) and anything else: read and ignored.
    Other(u8),
}

impl Msg {
    pub fn encode(&self) -> Vec<u8> {
        let u = |v: u32| v.to_be_bytes();
        let (id, body): (u8, Vec<u8>) = match self {
            Self::KeepAlive => return vec![0; 4],
            Self::Choke => (0, vec![]),
            Self::Unchoke => (1, vec![]),
            Self::Interested => (2, vec![]),
            Self::NotInterested => (3, vec![]),
            Self::Have(i) => (4, u(*i).to_vec()),
            Self::Bitfield(b) => (5, b.clone()),
            Self::Request(i, b, l) => (6, [u(*i), u(*b), u(*l)].concat()),
            Self::Piece(i, b, d) => (7, [&u(*i)[..], &u(*b), d].concat()),
            Self::Other(id) => (*id, vec![]),
        };
        let mut o = u(body.len() as u32 + 1).to_vec();
        o.push(id);
        o.extend(body);
        o
    }
}

/// Read one message; a length above `cap` is refused before any payload is read.
pub fn read_msg(r: &mut impl Read, cap: u32) -> Result<Msg, String> {
    let io = |e: std::io::Error| format!("peer: {e}");
    let mut l = [0u8; 4];
    r.read_exact(&mut l).map_err(io)?;
    let len = u32::from_be_bytes(l);
    if len == 0 {
        return Ok(Msg::KeepAlive);
    }
    if len > cap {
        return Err(format!("peer: message of {len} bytes is above {cap}"));
    }
    let mut b = vec![0u8; len as usize];
    r.read_exact(&mut b).map_err(io)?;
    let n = |o: usize| -> Result<u32, String> {
        b.get(o..o + 4)
            .map(|x| u32::from_be_bytes(x.try_into().unwrap()))
            .ok_or_else(|| "peer: short message".to_string())
    };
    Ok(match (b[0], len) {
        (0, 1) => Msg::Choke,
        (1, 1) => Msg::Unchoke,
        (2, 1) => Msg::Interested,
        (3, 1) => Msg::NotInterested,
        (4, 5) => Msg::Have(n(1)?),
        (5, _) => Msg::Bitfield(b[1..].to_vec()),
        (6, 13) => Msg::Request(n(1)?, n(5)?, n(9)?),
        (7, 9..) => Msg::Piece(n(1)?, n(5)?, b[9..].to_vec()),
        (0..=7, _) => return Err("peer: malformed message".into()),
        (id, _) => Msg::Other(id),
    })
}

/// One connected, unchoked peer.
struct Peer {
    s: TcpStream,
    have: Vec<u8>,
    choked: bool,
    cap: u32,
}

impl Peer {
    fn has(&self, i: usize) -> bool {
        self.have
            .get(i / 8)
            .is_some_and(|b| b & (0x80 >> (i % 8)) != 0)
    }

    fn send(&mut self, m: &Msg) -> Result<(), String> {
        self.s
            .write_all(&m.encode())
            .map_err(|e| format!("peer: {e}"))
    }

    /// Fold a state message into the peer's state; a piece block is returned to the caller.
    fn note(&mut self, m: Msg, npieces: usize) -> Result<Option<(u32, u32, Vec<u8>)>, String> {
        match m {
            Msg::Choke => self.choked = true,
            Msg::Unchoke => self.choked = false,
            Msg::Have(i) => {
                if i as usize >= npieces {
                    return Err("peer: have out of range".into());
                }
                self.have.resize(npieces.div_ceil(8), 0);
                self.have[i as usize / 8] |= 0x80 >> (i % 8);
            }
            Msg::Bitfield(b) => {
                if b.len() != npieces.div_ceil(8) {
                    return Err("peer: bitfield has the wrong length".into());
                }
                self.have = b;
            }
            Msg::Piece(i, o, d) => return Ok(Some((i, o, d))),
            _ => {}
        }
        Ok(None)
    }

    /// Connect, shake hands (the reply must carry our info-hash), say interested, and wait for
    /// unchoke, all within 30 s.
    fn connect(a: SocketAddr, t: &Torrent, id: &[u8; 20]) -> Result<Self, String> {
        let io = |e: std::io::Error| format!("peer {a}: {e}");
        let s = TcpStream::connect_timeout(&a, Duration::from_secs(5)).map_err(io)?;
        s.set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(io)?;
        s.set_write_timeout(Some(Duration::from_secs(10)))
            .map_err(io)?;
        let n = t.pieces.len();
        let mut p = Self {
            s,
            have: Vec::new(),
            choked: true,
            cap: 32768 + n.div_ceil(8) as u32,
        };
        p.s.write_all(&handshake(&t.info_hash, id)).map_err(io)?;
        let mut h = [0u8; 68];
        p.s.read_exact(&mut h).map_err(io)?;
        if parse_handshake(&h)?.0 != t.info_hash {
            return Err(format!("peer {a}: wrong info-hash"));
        }
        p.send(&Msg::Interested)?;
        let end = Instant::now() + Duration::from_secs(30);
        while p.choked {
            if Instant::now() > end {
                return Err(format!("peer {a}: no unchoke"));
            }
            let m = read_msg(&mut p.s, p.cap)?;
            p.note(m, n)?;
        }
        Ok(p)
    }

    /// Piece `i` of `len` bytes, in blocks of 16 KiB with a few requests in flight. Blocks must
    /// arrive in the order asked; anything else, or a choke, ends the connection.
    fn piece(&mut self, i: usize, len: u64, npieces: usize) -> Result<Vec<u8>, String> {
        let end = Instant::now() + Duration::from_secs(30 + len / 16384);
        let (mut buf, mut next, mut inflight) = (Vec::with_capacity(len as usize), 0u64, 0usize);
        while (buf.len() as u64) < len {
            while inflight < PIPELINE && next < len {
                let l = (len - next).min(BLOCK as u64) as u32;
                self.send(&Msg::Request(i as u32, next as u32, l))?;
                next += l as u64;
                inflight += 1;
            }
            if Instant::now() > end {
                return Err("peer: piece timed out".into());
            }
            let m = read_msg(&mut self.s, self.cap)?;
            if let Some((pi, off, d)) = self.note(m, npieces)? {
                let want = (len - buf.len() as u64).min(BLOCK as u64);
                if pi as usize != i || off as u64 != buf.len() as u64 || d.len() as u64 != want {
                    return Err("peer: unexpected block".into());
                }
                buf.extend(d);
                inflight -= 1;
            } else if self.choked {
                return Err("peer: choked us mid-piece".into());
            }
        }
        Ok(buf)
    }
}

// ---- seeding ----

/// A token bucket in bytes per second. `take` returns how long the caller must wait before it
/// may send `n` bytes; the debt model lets one block exceed a small burst without stalling forever.
pub struct Bucket {
    rate: u64,
    tokens: f64,
    at: Instant,
}

impl Bucket {
    /// `rate` of 0 means unlimited.
    pub fn new(rate: u64, now: Instant) -> Self {
        Self {
            rate,
            tokens: rate.max(BLOCK as u64) as f64,
            at: now,
        }
    }

    pub fn take(&mut self, n: usize, now: Instant) -> Duration {
        if self.rate == 0 {
            return Duration::ZERO;
        }
        let cap = self.rate.max(BLOCK as u64) as f64;
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        self.at = now;
        self.tokens = (self.tokens + dt * self.rate as f64).min(cap) - n as f64;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.rate as f64)
        }
    }
}

/// Seeding limits. A zero rate is unlimited.
pub struct SeedCfg {
    pub max_conns: usize,
    /// Peers unchoked at once; further interested peers stay choked.
    pub unchoke: usize,
    pub peer_bps: u64,
    pub total_bps: u64,
    /// With a staging directory the seeder announces to the trackers of the torrent
    /// (`event=completed`, `left=0`, then every `announce_every`).
    pub announce: Option<PathBuf>,
    pub announce_every: Duration,
}

impl Default for SeedCfg {
    fn default() -> Self {
        Self {
            max_conns: 20,
            unchoke: 4,
            peer_bps: 4 << 20,
            total_bps: 16 << 20,
            announce: None,
            announce_every: Duration::from_secs(1800),
        }
    }
}

/// Offset and length of a block request, or why it is refused: it must lie inside one piece of
/// the file and be 1 to 16 KiB.
pub fn request_span(t: &Torrent, i: u32, off: u32, len: u32) -> Result<(u64, usize), String> {
    let i = i as usize;
    if i >= t.pieces.len() {
        return Err(format!("request: piece {i} is outside the file"));
    }
    if len == 0 || len > BLOCK {
        return Err(format!("request: length {len} is not in 1..={BLOCK}"));
    }
    let start = i as u64 * t.piece_len;
    let plen = t.piece_len.min(t.length - start);
    if off as u64 + len as u64 > plen {
        return Err(format!("request: bytes {off}+{len} are outside piece {i}"));
    }
    Ok((start + off as u64, len as usize))
}

/// Refuse a torrent whose info-hash is not the pinned one (40 hex digits, any case).
pub fn check_info_hash(t: &Torrent, pinned: &str) -> Result<(), String> {
    if pinned.trim().eq_ignore_ascii_case(&t.info_hash_hex()) {
        Ok(())
    } else {
        Err(format!(
            "torrent: info-hash {} is not the pinned {}; refused",
            t.info_hash_hex(),
            pinned.trim()
        ))
    }
}

/// Check that `file` holds exactly the data of `t` (length and every piece hash).
pub fn verify_file(t: &Torrent, file: &Path) -> Result<(), String> {
    let mut f = File::open(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let n = f.metadata().map_err(|e| e.to_string())?.len();
    if n != t.length {
        return Err(format!(
            "{}: {n} bytes, the torrent says {}",
            file.display(),
            t.length
        ));
    }
    for (i, want) in t.pieces.iter().enumerate() {
        let mut b = vec![0u8; t.piece_len.min(t.length - i as u64 * t.piece_len) as usize];
        f.read_exact(&mut b)
            .map_err(|e| format!("{}: {e}", file.display()))?;
        if sha1(&b) != *want {
            return Err(format!(
                "{}: piece {i} does not match the torrent",
                file.display()
            ));
        }
    }
    Ok(())
}

/// What a connection thread shares with the others.
struct Shared<'a> {
    t: &'a Torrent,
    file: &'a Path,
    id: [u8; 20],
    cfg: &'a SeedCfg,
    /// Unchoked peers now.
    slots: AtomicUsize,
    global: Mutex<Bucket>,
    stop: &'a AtomicBool,
}

/// Serve one inbound connection until it ends.
fn serve_peer(mut s: TcpStream, sh: &Shared) -> Result<(), String> {
    let (t, cfg) = (sh.t, sh.cfg);
    let io = |e: std::io::Error| format!("peer: {e}");
    s.set_nonblocking(false).map_err(io)?;
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(io)?;
    s.set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(io)?;
    let mut h = [0u8; 68];
    s.read_exact(&mut h).map_err(io)?;
    if parse_handshake(&h)?.0 != t.info_hash {
        return Err("peer: wrong info-hash".into());
    }
    s.write_all(&handshake(&t.info_hash, &sh.id)).map_err(io)?;
    let n = t.pieces.len();
    let mut bf = vec![0xffu8; n.div_ceil(8)];
    if n % 8 != 0 {
        *bf.last_mut().unwrap() = 0xff << (8 - n % 8);
    }
    s.write_all(&Msg::Bitfield(bf).encode()).map_err(io)?;
    let mut f = File::open(sh.file).map_err(|e| format!("{}: {e}", sh.file.display()))?;
    let mut mine = Bucket::new(cfg.peer_bps, Instant::now());
    let (mut open, mut last) = (false, Instant::now());
    let r = loop {
        if sh.stop.load(Ordering::Relaxed) || last.elapsed() > Duration::from_secs(120) {
            break Ok(());
        }
        // wait for the first byte of a message in short steps so a stop is seen
        s.set_read_timeout(Some(Duration::from_millis(200)))
            .map_err(io)?;
        match s.peek(&mut [0u8; 1]) {
            Ok(0) => break Ok(()),
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(e) => break Err(io(e)),
        }
        s.set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(io)?;
        last = Instant::now();
        let mut step = || -> Result<(), String> {
            match read_msg(&mut s, 1024)? {
                Msg::Interested if !open => {
                    if sh.slots.fetch_add(1, Ordering::SeqCst) < cfg.unchoke {
                        open = true;
                        s.write_all(&Msg::Unchoke.encode()).map_err(io)?;
                    } else {
                        sh.slots.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                Msg::NotInterested if open => {
                    open = false;
                    sh.slots.fetch_sub(1, Ordering::SeqCst);
                    s.write_all(&Msg::Choke.encode()).map_err(io)?;
                }
                Msg::Request(i, o, l) if open => {
                    let (at, len) = request_span(t, i, o, l)?;
                    let mut b = vec![0u8; len];
                    f.seek(SeekFrom::Start(at))
                        .and_then(|_| f.read_exact(&mut b))
                        .map_err(io)?;
                    let now = Instant::now();
                    let w = mine
                        .take(len, now)
                        .max(sh.global.lock().unwrap().take(len, now));
                    std::thread::sleep(w);
                    s.write_all(&Msg::Piece(i, o, b).encode()).map_err(io)?;
                }
                _ => {}
            }
            Ok(())
        };
        if let Err(e) = step() {
            break Err(e);
        }
    };
    if open {
        sh.slots.fetch_sub(1, Ordering::SeqCst);
    }
    r
}

/// Seed `file` to BEP-3 peers on `l` until `stop` is set. The file is verified against the piece
/// hashes first; a mismatch is an error and nothing is served. Only handshakes for the info-hash
/// of `t` are answered. A peer that asks outside the file, for more than 16 KiB, or sends
/// malformed data is dropped. At most `cfg.unchoke` peers are unchoked and `cfg.max_conns` are
/// connected; upload is limited per peer and in total.
pub fn seed(
    t: &Torrent,
    file: &Path,
    l: &TcpListener,
    cfg: &SeedCfg,
    stop: &AtomicBool,
) -> Result<(), String> {
    verify_file(t, file)?;
    l.set_nonblocking(true).map_err(|e| e.to_string())?;
    let port = l.local_addr().map_err(|e| e.to_string())?.port();
    let sh = Shared {
        t,
        file,
        id: peer_id(),
        cfg,
        slots: AtomicUsize::new(0),
        global: Mutex::new(Bucket::new(cfg.total_bps, Instant::now())),
        stop,
    };
    let conns = AtomicUsize::new(0);
    std::thread::scope(|sc| {
        if let Some(dir) = &cfg.announce {
            sc.spawn(|| {
                let mut ev = "completed";
                while !stop.load(Ordering::Relaxed) {
                    announce(t, dir, &sh.id, port, 0, ev);
                    ev = "";
                    let end = Instant::now() + cfg.announce_every;
                    while Instant::now() < end && !stop.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            });
        }
        while !stop.load(Ordering::Relaxed) {
            match l.accept() {
                Ok((s, a)) => {
                    if conns.fetch_add(1, Ordering::SeqCst) >= cfg.max_conns {
                        conns.fetch_sub(1, Ordering::SeqCst);
                        continue; // dropped: too many connections
                    }
                    let (conns, sh) = (&conns, &sh);
                    sc.spawn(move || {
                        if let Err(e) = serve_peer(s, sh) {
                            eprintln!("xone: seed peer {a}: {e}");
                        }
                        conns.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(e) => eprintln!("xone: seed accept: {e}"),
            }
        }
    });
    Ok(())
}

// ---- download ----

/// A `Range` read: `(url, start, len)`.
type RangeGet<'a> = &'a dyn Fn(&str, u64, u64) -> Result<Vec<u8>, String>;

struct State {
    f: File,
    todo: VecDeque<usize>,
    inflight: usize,
    /// (piece, source) pairs that failed; a source is a peer number or `WEB`.
    failed: HashSet<(usize, usize)>,
    last: String,
    banned: Vec<SocketAddr>,
}

const WEB: usize = usize::MAX;

/// What a worker does next: serve a piece, wait for one that may come back, or stop.
enum Take {
    Piece(usize),
    Wait,
    Done,
}

fn take(st: &Mutex<State>, src: usize, can: &dyn Fn(usize) -> bool) -> Take {
    let mut s = st.lock().unwrap();
    let pos = (0..s.todo.len()).find(|&k| can(s.todo[k]) && !s.failed.contains(&(s.todo[k], src)));
    match pos {
        Some(k) => {
            s.inflight += 1;
            Take::Piece(s.todo.remove(k).unwrap())
        }
        None if s.inflight > 0 => Take::Wait,
        None => Take::Done,
    }
}

/// Hash `b`; a match is written and the piece is done, anything else puts the piece back for
/// another source and records `why`.
fn settle(
    st: &Mutex<State>,
    t: &Torrent,
    i: usize,
    src: usize,
    b: Result<Vec<u8>, String>,
) -> bool {
    let mut s = st.lock().unwrap();
    s.inflight -= 1;
    let r = match b {
        Ok(b) if sha1(&b) == t.pieces[i] => {
            s.f.seek(SeekFrom::Start(i as u64 * t.piece_len))
                .and_then(|_| s.f.write_all(&b))
                .map_err(|e| format!("piece {i}: write: {e}"))
        }
        Ok(_) => Err(format!("piece {i} failed its SHA-1; refused")),
        Err(e) => Err(e),
    };
    match r {
        Ok(()) => true,
        Err(e) => {
            s.last = e;
            s.failed.insert((i, src));
            s.todo.push_front(i);
            false
        }
    }
}

/// [`download_ex`] without peers.
pub fn download(t: &Torrent, dest: &Path, max: u64, get: RangeGet) -> Result<(), String> {
    download_ex(t, dest, max, get, &[], &peer_id()).map(|_| ())
}

/// Download the file of `t` into `dest` from its web seeds (`get(url, start, len)` is a `Range`
/// read) and from `peers`, whichever has a missing piece. Pieces already in `dest.part` that match
/// their hash are kept, so a rerun resumes. A piece is written only after its SHA-1 matches; a
/// web seed that returns a bad piece is skipped for it, and a peer that does is banned (its
/// address is in the returned list) and the piece is taken from another source. A piece no source
/// serves correctly fails the run. Up to 8 peers are used at once; `max` bounds the file size.
pub fn download_ex(
    t: &Torrent,
    dest: &Path,
    max: u64,
    get: RangeGet,
    peers: &[SocketAddr],
    id: &[u8; 20],
) -> Result<Vec<SocketAddr>, String> {
    if t.length > max {
        return Err(format!(
            "torrent: file of {} bytes is above the limit {max}",
            t.length
        ));
    }
    if t.webseeds.is_empty() && peers.is_empty() {
        return Err("torrent: no web seeds (url-list) and no peers".into());
    }
    let part = PathBuf::from(format!("{}.part", dest.display()));
    if let Some(p) = part.parent() {
        fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&part)
        .map_err(|e| format!("{}: {e}", part.display()))?;
    f.set_len(t.length).map_err(|e| e.to_string())?;
    let io = |e: std::io::Error| format!("{}: {e}", part.display());
    let span = |i: usize| {
        let start = i as u64 * t.piece_len;
        (start, t.piece_len.min(t.length - start))
    };
    let mut todo = VecDeque::new();
    for (i, want) in t.pieces.iter().enumerate() {
        let (start, len) = span(i);
        let mut have = vec![0u8; len as usize];
        f.seek(SeekFrom::Start(start)).map_err(io)?;
        f.read_exact(&mut have).map_err(io)?;
        if sha1(&have) != *want {
            todo.push_back(i);
        }
    }
    let st = Mutex::new(State {
        f,
        todo,
        inflight: 0,
        failed: HashSet::new(),
        last: String::new(),
        banned: Vec::new(),
    });
    let queue = Mutex::new(peers.iter().copied().collect::<VecDeque<_>>());
    let n = t.pieces.len();
    std::thread::scope(|sc| {
        for w in 0..MAX_PEERS.min(peers.len()) {
            let (st, queue) = (&st, &queue);
            sc.spawn(move || {
                while let Some(a) = queue.lock().unwrap().pop_front() {
                    let mut p = match Peer::connect(a, t, id) {
                        Ok(p) => p,
                        Err(e) => {
                            st.lock().unwrap().last = e;
                            continue;
                        }
                    };
                    // a source id per peer address; failures are remembered per source
                    let src = w << 32 | a.port() as usize;
                    loop {
                        let i = match take(st, src, &|i| p.has(i)) {
                            Take::Piece(i) => i,
                            Take::Wait => {
                                std::thread::sleep(Duration::from_millis(20));
                                continue;
                            }
                            Take::Done => break,
                        };
                        let b = p.piece(i, span(i).1, n);
                        let bad = matches!(&b, Ok(b) if sha1(b) != t.pieces[i]);
                        if !settle(st, t, i, src, b) {
                            if bad {
                                st.lock().unwrap().banned.push(a);
                            }
                            break; // a peer that failed or cheated is dropped
                        }
                    }
                }
            });
        }
        // the web seeds are read on the calling thread (`get` need not be `Sync`)
        while !t.webseeds.is_empty() {
            let i = match take(&st, WEB, &|_| true) {
                Take::Piece(i) => i,
                Take::Wait => {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
                Take::Done => break,
            };
            let (start, len) = span(i);
            let mut last = String::new();
            let good = t.webseeds.iter().find_map(|u| match get(u, start, len) {
                Ok(b) if sha1(&b) == t.pieces[i] => Some(b),
                Ok(_) => {
                    last = format!("piece {i} from {u} failed its SHA-1; refused");
                    None
                }
                Err(e) => {
                    last = format!("piece {i} from {u}: {e}");
                    None
                }
            });
            settle(&st, t, i, WEB, good.ok_or(last));
        }
    });
    let s = st.into_inner().unwrap();
    if let Some(i) = s.todo.front() {
        return Err(if s.last.is_empty() {
            format!("torrent: no source for piece {i}")
        } else {
            s.last
        });
    }
    s.f.sync_all().map_err(io)?;
    drop(s.f);
    fs::rename(&part, dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    Ok(s.banned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-torrent-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// Vector computed with python3 hashlib: sha1 of the bencoded info dict
    /// `d6:lengthi11e4:name5:a.bin12:piece lengthi16384e6:pieces20:<sha1 of "hello world">e`,
    /// where sha1(b"hello world") = 2aae6c35c94fcfb415dbe95f408b9ce91ee846ed.
    #[test]
    fn infohash_matches_python_vector() {
        let d = tmp("vec");
        fs::write(d.join("a.bin"), b"hello world").unwrap();
        let raw = make(&d.join("a.bin"), 16384, &["http://h/".into()]).unwrap();
        let t = Torrent::parse(&raw).unwrap();
        assert_eq!(
            t.info_hash_hex(),
            "4db898bd824ba60d1adcfb0377c58839817b0243"
        );
        assert_eq!(t.webseeds, ["http://h/a.bin"]);
        assert_eq!(t.pieces.len(), 1);
        let mut again = Vec::new();
        encode(&decode(&raw).unwrap(), &mut again);
        assert_eq!(again, raw);
        // 20 hash bytes declared for a 5-byte file with 4-byte pieces needs 2 pieces
        let bad =
            b"d4:infod6:lengthi5e12:piece lengthi4e4:name1:a6:pieces20:aaaaaaaaaaaaaaaaaaaaee";
        assert!(Torrent::parse(bad).is_err());
    }

    /// 10 bytes, 4-byte pieces. A corrupt piece is refused and not written; after the fault is
    /// gone a rerun fetches only the piece not yet on disk (resume).
    #[test]
    fn corrupt_piece_refused_and_rerun_resumes() {
        let d = tmp("dl");
        let data: Vec<u8> = (0..10u8).collect();
        fs::write(d.join("f.snap"), &data).unwrap();
        let raw = make(&d.join("f.snap"), 4, &["http://h/f.snap".into()]).unwrap();
        let t = Torrent::parse(&raw).unwrap();
        let out = d.join("out.snap");
        let calls = RefCell::new(Vec::new());
        let corrupt = RefCell::new(Some(4u64)); // piece 1 starts at byte 4
        let get = |_: &str, s: u64, l: u64| {
            calls.borrow_mut().push(s);
            let mut b = data[s as usize..(s + l) as usize].to_vec();
            if *corrupt.borrow() == Some(s) {
                b[0] ^= 0xff;
            }
            Ok(b)
        };
        let e = download(&t, &out, 1 << 20, &get).unwrap_err();
        assert!(e.contains("piece 1") && e.contains("refused"), "{e}");
        assert!(!out.exists());
        let part = fs::read(d.join("out.snap.part")).unwrap();
        assert_eq!(&part[..4], &data[..4]);
        assert_eq!(&part[4..8], &[0; 4], "the corrupt piece was not written");
        calls.borrow_mut().clear();
        *corrupt.borrow_mut() = None;
        download(&t, &out, 1 << 20, &get).unwrap();
        assert_eq!(*calls.borrow(), [4], "pieces 0 and 2 were kept");
        assert_eq!(fs::read(&out).unwrap(), data);
        let e = download(&t, &d.join("x"), 5, &get).unwrap_err();
        assert!(e.contains("above the limit"), "{e}");
    }

    // ---- slice 2: tracker and peers ----

    /// BEP-3 "Handshake": `<pstrlen><pstr><reserved 8><info_hash 20><peer_id 20>`, pstrlen 19,
    /// pstr "BitTorrent protocol" (68 bytes). Messages: `<length prefix u32 BE><id><payload>`;
    /// choke 0, unchoke 1, interested 2, have 4 `<index>`, bitfield 5, request 6
    /// `<index><begin><length>`, piece 7 `<index><begin><block>`. Bytes written by hand.
    #[test]
    fn wire_layouts_follow_bep3() {
        let h = handshake(&[1; 20], &[2; 20]);
        let mut want = vec![19];
        want.extend_from_slice(b"BitTorrent protocol");
        want.extend([0; 8]);
        want.extend([1; 20]);
        want.extend([2; 20]);
        assert_eq!(h.to_vec(), want);
        assert_eq!(parse_handshake(&h).unwrap(), ([1; 20], [2; 20]));
        let mut bad = h;
        bad[3] ^= 1;
        assert!(parse_handshake(&bad).is_err());
        assert_eq!(Msg::KeepAlive.encode(), [0, 0, 0, 0]);
        assert_eq!(Msg::Unchoke.encode(), [0, 0, 0, 1, 1]);
        assert_eq!(Msg::Interested.encode(), [0, 0, 0, 1, 2]);
        assert_eq!(Msg::Have(7).encode(), [0, 0, 0, 5, 4, 0, 0, 0, 7]);
        assert_eq!(
            Msg::Request(1, 16384, 16384).encode(),
            [0, 0, 0, 13, 6, 0, 0, 0, 1, 0, 0, 0x40, 0, 0, 0, 0x40, 0]
        );
        assert_eq!(
            Msg::Piece(2, 0, vec![9, 9]).encode(),
            [0, 0, 0, 11, 7, 0, 0, 0, 2, 0, 0, 0, 0, 9, 9]
        );
        for m in [
            Msg::KeepAlive,
            Msg::Choke,
            Msg::Unchoke,
            Msg::Interested,
            Msg::NotInterested,
            Msg::Have(3),
            Msg::Bitfield(vec![0xa0, 1]),
            Msg::Request(1, 2, 3),
            Msg::Piece(1, 2, vec![5; 40]),
            Msg::Other(20),
        ] {
            assert_eq!(read_msg(&mut &m.encode()[..], 1000).unwrap(), m);
        }
        // above the cap, and a have with the wrong length
        assert!(read_msg(&mut &Msg::Piece(0, 0, vec![0; 100]).encode()[..], 50).is_err());
        assert!(read_msg(&mut &[0u8, 0, 0, 3, 4, 0, 0][..], 50).is_err());
    }

    /// BEP-23 compact peers: 6 bytes each, 4 for the IPv4 address and 2 for the port, big-endian.
    #[test]
    fn tracker_reply_compact_peers() {
        let mut r = b"d8:intervali1800e5:peers12:".to_vec();
        r.extend([10, 0, 0, 1, 0x1a, 0xe1, 127, 0, 0, 1, 0xc3, 0x50]);
        r.push(b'e');
        let p = parse_tracker(&r).unwrap();
        assert_eq!(
            p,
            [
                "10.0.0.1:6881".parse().unwrap(),
                "127.0.0.1:50000".parse().unwrap()
            ]
        );
        let e = parse_tracker(b"d14:failure reason7:no goode").unwrap_err();
        assert!(e.contains("no good"), "{e}");
        assert!(parse_tracker(b"d5:peers5:abcdee").is_err());
        assert!(parse_tracker(b"d5:peersld2:ip1:a4:porti1eeee").is_err());
        let t = Torrent {
            name: "a".into(),
            length: 9,
            piece_len: 4,
            pieces: vec![],
            webseeds: vec![],
            trackers: vec![],
            info_hash: [0xab; 20],
        };
        let u = announce_url("http://t/a", &t, &[b'-'; 20]);
        assert!(u.starts_with("http://t/a?info_hash=%AB%AB") && u.contains("&left=9&compact=1"));
    }

    /// A fake seeder on loopback: bitfield `bits` (None: all pieces), a corrupt first byte if
    /// `bad`, and a pause before its handshake reply of `lag_ms`. One connection.
    fn fake_peer(
        t: &Torrent,
        data: Vec<u8>,
        bad: bool,
        lag_ms: u64,
        only: Option<usize>,
    ) -> SocketAddr {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let (ih, n, pl) = (t.info_hash, t.pieces.len(), t.piece_len as usize);
        std::thread::spawn(move || {
            let Ok((mut s, _)) = l.accept() else { return };
            let mut h = [0u8; 68];
            s.read_exact(&mut h).unwrap();
            assert_eq!(parse_handshake(&h).unwrap().0, ih);
            std::thread::sleep(Duration::from_millis(lag_ms));
            s.write_all(&handshake(&ih, &[7; 20])).unwrap();
            let mut bf = vec![0u8; n.div_ceil(8)];
            for i in 0..n {
                if only.is_none_or(|o| o == i) {
                    bf[i / 8] |= 0x80 >> (i % 8);
                }
            }
            s.write_all(&Msg::Bitfield(bf).encode()).unwrap();
            s.write_all(&Msg::Unchoke.encode()).unwrap();
            while let Ok(m) = read_msg(&mut s, 1 << 16) {
                if let Msg::Request(i, b, l) = m {
                    let o = i as usize * pl + b as usize;
                    let mut blk = data[o..o + l as usize].to_vec();
                    if bad {
                        blk[0] ^= 0xff;
                    }
                    if s.write_all(&Msg::Piece(i, b, blk).encode()).is_err() {
                        return;
                    }
                }
            }
        });
        addr
    }

    fn peer_torrent(n: &str) -> (PathBuf, Vec<u8>, Torrent) {
        let d = tmp(n);
        // 3 pieces of 20000 bytes (two blocks each), the last one short
        let data: Vec<u8> = (0..50000u32).map(|i| (i * 7 % 251) as u8).collect();
        fs::write(d.join("f.snap"), &data).unwrap();
        let raw = make(&d.join("f.snap"), 20000, &["http://h/f.snap".into()]).unwrap();
        (d, data, Torrent::parse(&raw).unwrap())
    }

    fn no_web(_: &str, _: u64, _: u64) -> Result<Vec<u8>, String> {
        Err("no web seed".into())
    }

    /// Peers only: the file comes from one fake seeder, hash-checked.
    #[test]
    fn downloads_from_a_peer() {
        let (d, data, mut t) = peer_torrent("peer");
        t.webseeds.clear();
        let a = fake_peer(&t, data.clone(), false, 0, None);
        let out = d.join("out.snap");
        let banned = download_ex(&t, &out, 1 << 20, &no_web, &[a], &[9; 20]).unwrap();
        assert!(banned.is_empty());
        assert_eq!(fs::read(&out).unwrap(), data);
    }

    /// A peer that sends a bad piece is banned, nothing of it is written, and the piece is fetched
    /// from another peer.
    #[test]
    fn bad_peer_banned_piece_refetched_elsewhere() {
        let (d, data, mut t) = peer_torrent("ban");
        t.webseeds.clear();
        let bad = fake_peer(&t, data.clone(), true, 0, None);
        let good = fake_peer(&t, data.clone(), false, 300, None);
        let out = d.join("out.snap");
        let banned = download_ex(&t, &out, 1 << 20, &no_web, &[bad, good], &[9; 20]).unwrap();
        assert_eq!(banned, [bad]);
        assert_eq!(fs::read(&out).unwrap(), data);
        // only a bad peer and no other source: the run fails and the file is not installed
        let (d, data, mut t) = peer_torrent("ban2");
        t.webseeds.clear();
        let bad = fake_peer(&t, data, true, 0, None);
        let e = download_ex(&t, &d.join("o"), 1 << 20, &no_web, &[bad], &[9; 20]).unwrap_err();
        assert!(e.contains("failed its SHA-1"), "{e}");
        assert!(!d.join("o").exists());
    }

    /// Peers and web seeds combine: the peer has only piece 1, the web seed serves the others.
    #[test]
    fn peer_and_web_seed_share_pieces() {
        let (d, data, t) = peer_torrent("mix");
        let a = fake_peer(&t, data.clone(), false, 0, Some(1));
        let calls = RefCell::new(Vec::new());
        let get = |_: &str, s: u64, l: u64| {
            calls.borrow_mut().push(s);
            std::thread::sleep(Duration::from_millis(60));
            Ok(data[s as usize..(s + l) as usize].to_vec())
        };
        let out = d.join("out.snap");
        download_ex(&t, &out, 1 << 20, &get, &[a], &[9; 20]).unwrap();
        assert_eq!(fs::read(&out).unwrap(), data);
        assert!(!calls.borrow().contains(&20000), "{:?}", calls.borrow());
    }

    /// Run `seed` on loopback for the body of `f`, then stop it.
    fn with_seeder<R>(
        t: &Torrent,
        file: &Path,
        cfg: SeedCfg,
        f: impl FnOnce(SocketAddr) -> R,
    ) -> R {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|sc| {
            let h = sc.spawn(|| seed(t, file, &l, &cfg, &stop));
            let r = f(addr);
            stop.store(true, Ordering::Relaxed);
            h.join().unwrap().unwrap();
            r
        })
    }

    /// The seeder and the downloader move a file end to end; the result equals the source.
    #[test]
    fn seeder_feeds_the_downloader() {
        let (d, data, mut t) = peer_torrent("seed");
        t.webseeds.clear();
        let out = d.join("out.snap");
        with_seeder(&t, &d.join("f.snap"), SeedCfg::default(), |a| {
            let banned = download_ex(&t, &out, 1 << 20, &no_web, &[a], &[9; 20]).unwrap();
            assert!(banned.is_empty());
        });
        assert_eq!(fs::read(&out).unwrap(), data);
    }

    /// Oversized and out-of-file requests, and a wrong info-hash, end the connection; a file
    /// that is not the torrent's is not served at all.
    #[test]
    fn seeder_refuses_bad_requests_and_bad_files() {
        let (d, data, t) = peer_torrent("refuse");
        // 20000-byte pieces: block 16384 + 16384 would pass the end of piece 0
        for (i, o, l) in [
            (0, 0, 16385),
            (0, 0, 0),
            (3, 0, 10),
            (0, 19990, 11),
            (2, 9999, 2),
        ] {
            assert!(request_span(&t, i, o, l).is_err(), "{i} {o} {l}");
        }
        assert_eq!(request_span(&t, 2, 0, 10000).unwrap(), (40000, 10000));
        with_seeder(&t, &d.join("f.snap"), SeedCfg::default(), |a| {
            let open = |ih: [u8; 20]| {
                let mut s = TcpStream::connect(a).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                s.write_all(&handshake(&ih, &[1; 20])).unwrap();
                s
            };
            let mut s = open([0; 20]); // another torrent: no reply at all
            let mut h = [0u8; 68];
            assert!(s.read_exact(&mut h).is_err());
            let mut s = open(t.info_hash);
            s.read_exact(&mut h).unwrap();
            assert!(matches!(read_msg(&mut s, 1 << 16), Ok(Msg::Bitfield(b)) if b == [0xe0]));
            s.write_all(&Msg::Interested.encode()).unwrap();
            assert_eq!(read_msg(&mut s, 64), Ok(Msg::Unchoke));
            s.write_all(&Msg::Request(0, 0, 16385).encode()).unwrap();
            assert!(read_msg(&mut s, 1 << 16).is_err()); // dropped, no data
            let mut s = open(t.info_hash);
            s.read_exact(&mut h).unwrap();
            read_msg(&mut s, 1 << 16).unwrap();
            s.write_all(&Msg::Interested.encode()).unwrap();
            read_msg(&mut s, 64).unwrap();
            s.write_all(&Msg::Request(3, 0, 10).encode()).unwrap();
            assert!(read_msg(&mut s, 1 << 16).is_err());
            let _ = data.len();
        });
        let mut bad = fs::read(d.join("f.snap")).unwrap();
        bad[7] ^= 1;
        fs::write(d.join("bad.snap"), bad).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let e = seed(
            &t,
            &d.join("bad.snap"),
            &l,
            &SeedCfg::default(),
            &AtomicBool::new(false),
        );
        assert!(e.unwrap_err().contains("piece 0 does not match"));
    }

    /// Only `unchoke` peers get a slot; a second interested peer is not unchoked.
    #[test]
    fn seeder_unchoke_limit() {
        let (d, _, t) = peer_torrent("slots");
        let cfg = SeedCfg {
            unchoke: 1,
            ..SeedCfg::default()
        };
        with_seeder(&t, &d.join("f.snap"), cfg, |a| {
            let conn = || {
                let mut s = TcpStream::connect(a).unwrap();
                s.set_read_timeout(Some(Duration::from_millis(600)))
                    .unwrap();
                s.write_all(&handshake(&t.info_hash, &[1; 20])).unwrap();
                s.read_exact(&mut [0u8; 68]).unwrap();
                read_msg(&mut s, 1 << 16).unwrap();
                s.write_all(&Msg::Interested.encode()).unwrap();
                s
            };
            let mut first = conn();
            assert_eq!(read_msg(&mut first, 64), Ok(Msg::Unchoke));
            let mut second = conn();
            assert!(read_msg(&mut second, 64).is_err()); // timeout: still choked
        });
    }

    /// Bytes allowed in a window never exceed rate * time + burst.
    #[test]
    fn bucket_bounds_the_rate() {
        let t0 = Instant::now();
        let mut b = Bucket::new(32768, t0);
        let mut at = t0;
        let mut sent = 0usize;
        // ask for 10 blocks at once, wait as told, repeat: 1 MiB must take about 32 s
        while sent < 1 << 20 {
            at += b.take(16384, at);
            sent += 16384;
        }
        let secs = (at - t0).as_secs_f64();
        assert!((30.0..=33.0).contains(&secs), "{secs}");
        assert_eq!(Bucket::new(0, t0).take(1 << 30, t0), Duration::ZERO);
    }

    #[test]
    fn pinned_info_hash_mismatch_refused() {
        let (_, _, t) = peer_torrent("pin");
        check_info_hash(&t, &t.info_hash_hex().to_uppercase()).unwrap();
        let e = check_info_hash(&t, &"0".repeat(40)).unwrap_err();
        assert!(e.contains("is not the pinned"));
    }
}
