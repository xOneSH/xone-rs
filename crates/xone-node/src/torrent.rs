//! Peer-to-peer snapshot distribution, slice 1: a BEP-3 metainfo (`.torrent`) with
//! BEP-19 web seeds for one snapshot file, and a download that reads the web seeds with HTTP
//! `Range` requests. Every piece is checked against its SHA-1 before it is written, and a piece
//! that fails is refused. SHA-1 here is the BitTorrent piece format only; the snapshot's own
//! SHA-256 checks and pins still decide whether it is installed. The peer wire protocol
//! (DHT, trackers, peers) is not here.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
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
        let mut enc = Vec::new();
        // ponytail: re-encoded, equal to the original only for canonical input; the hash is shown, not trusted
        encode(info, &mut enc);
        Ok(Self {
            name: String::from_utf8_lossy(name).into_owned(),
            length,
            piece_len,
            pieces: ph.chunks(20).map(|c| c.try_into().unwrap()).collect(),
            webseeds,
            info_hash: sha1(&enc),
        })
    }

    pub fn info_hash_hex(&self) -> String {
        alloy_primitives::hex::encode(self.info_hash)
    }
}

/// A `Range` read: `(url, start, len)`.
type RangeGet<'a> = &'a dyn Fn(&str, u64, u64) -> Result<Vec<u8>, String>;

/// Download the file of `t` into `dest` through `get(url, start, len)` (a `Range` read). Pieces
/// already in `dest.part` that match their hash are kept, so a rerun resumes. A piece is written
/// only after its SHA-1 matches; a web seed that returns a bad piece is skipped for it, and a
/// piece no web seed serves correctly fails the run. `max` bounds the file size.
pub fn download(t: &Torrent, dest: &Path, max: u64, get: RangeGet) -> Result<(), String> {
    if t.length > max {
        return Err(format!(
            "torrent: file of {} bytes is above the limit {max}",
            t.length
        ));
    }
    if t.webseeds.is_empty() {
        return Err("torrent: no web seeds (url-list)".into());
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
    for (i, want) in t.pieces.iter().enumerate() {
        let start = i as u64 * t.piece_len;
        let len = t.piece_len.min(t.length - start);
        let mut have = vec![0u8; len as usize];
        f.seek(SeekFrom::Start(start)).map_err(io)?;
        f.read_exact(&mut have).map_err(io)?;
        if sha1(&have) == *want {
            continue;
        }
        let mut last = String::new();
        let good = t.webseeds.iter().find_map(|u| match get(u, start, len) {
            Ok(b) if sha1(&b) == *want => Some(b),
            Ok(_) => {
                last = format!("piece {i} from {u} failed its SHA-1; refused");
                None
            }
            Err(e) => {
                last = format!("piece {i} from {u}: {e}");
                None
            }
        });
        let b = good.ok_or(last)?;
        f.seek(SeekFrom::Start(start)).map_err(io)?;
        f.write_all(&b).map_err(io)?;
    }
    f.sync_all().map_err(io)?;
    fs::rename(&part, dest).map_err(|e| format!("{}: {e}", dest.display()))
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
    /// gone a rerun fetches only the pieces not yet on disk (resume).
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
        assert_eq!(*calls.borrow(), [4, 8], "piece 0 was kept");
        assert_eq!(fs::read(&out).unwrap(), data);
        let e = download(&t, &d.join("x"), 5, &get).unwrap_err();
        assert!(e.contains("above the limit"), "{e}");
    }
}
