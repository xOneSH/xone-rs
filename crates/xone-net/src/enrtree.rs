//! Verification of signed DNS discovery trees (EIP-1459 `enrtree`). The tree checks are pure
//! functions: they take TXT strings and decide whether each is acceptable. The file also holds a
//! small UDP/TCP TXT resolver (`lookup_txt*`, nameservers from `/etc/resolv.conf`). No connection
//! to discv4. Nothing here produces a dial: a verified ENR record is only a
//! candidate that the existing netrestrict, trust, capacity and XDC status-handshake rules still judge.
//!
//! Rules: the root is signed (keccak256 of the root text before ` sig=`, secp256k1, recoverable)
//! by the pinned key; a root with a lower sequence than the last accepted one is refused
//! (rollback); every child entry must hash (first 16 bytes of keccak256, base32 without padding)
//! to the name that pointed at it; an entry is at most [`MAX_ENTRY_LEN`] bytes and a branch lists
//! at most [`MAX_CHILDREN`] names; a walk visits at most [`MAX_ENTRIES`] entries and refuses a name
//! it has seen (so a cycle ends).
//!
//! Trust model: DNS is an untrusted transport here, and answers are not DNSSEC-validated,
//! as in geth (`p2p/dnsdisc`) and EIP-1459. Authenticity comes from the URL: the pinned key signs
//! the root, the root commits to the tree by hash, and every entry must hash to the name that
//! pointed at it. An attacker on the DNS path (spoofing, a poisoned cache, an unsigned zone) can
//! withhold or delay answers, or replay an older correctly signed root (refused once a higher
//! sequence was accepted), but cannot add, change or remove a peer in the tree. A forged answer
//! fails as [`TreeError::Signature`], [`TreeError::HashMismatch`] or a parse error.

use alloy_primitives::keccak256;
use secp256k1::{
    ecdsa::{RecoverableSignature, RecoveryId},
    Message, SecretKey,
};
use std::collections::HashSet;

pub const MAX_ENTRY_LEN: usize = 512;
pub const MAX_CHILDREN: usize = 13;
pub const MAX_ENTRIES: usize = 2_000;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum TreeError {
    #[error("malformed root record")]
    Root,
    #[error("root signature does not match the pinned key")]
    Signature,
    #[error("root sequence {got} is below the last accepted {last}")]
    Rollback { got: u64, last: u64 },
    #[error("entry is larger than {MAX_ENTRY_LEN} bytes")]
    TooLong,
    #[error("entry does not hash to the name it was fetched under")]
    HashMismatch,
    #[error("malformed entry")]
    Entry,
    #[error("branch lists more than {MAX_CHILDREN} children")]
    TooManyChildren,
    #[error("entry limit {MAX_ENTRIES} reached")]
    TooManyEntries,
    #[error("name seen twice: a cycle or a duplicate")]
    Seen,
    #[error("malformed enrtree URL")]
    Url,
    #[error("DNS lookup failed")]
    Dns,
    #[error("malformed ENR")]
    Enr,
    #[error("malformed tree signing key")]
    Key,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Root {
    pub enr_root: String,
    pub link_root: String,
    pub seq: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Entry {
    Branch(Vec<String>),
    /// An `enrtree://` link to another tree (not followed by this module).
    Link(String),
    /// The text of an `enr:` record. Decoding it is the caller's, and an address that fails the
    /// network restrictions is dropped there.
    Enr(String),
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn idx(x: u32) -> usize {
    usize::try_from(x).unwrap_or(0)
}

fn base32(bytes: &[u8]) -> String {
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(B32[idx((acc >> bits) & 31)]));
        }
    }
    if bits > 0 {
        out.push(char::from(B32[idx((acc << (5 - bits)) & 31)]));
    }
    out
}

fn b64url(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// The name a child entry must have: base32 of the first 16 bytes of its keccak256.
pub fn entry_name(text: &str) -> String {
    base32(&keccak256(text.as_bytes())[..16])
}

/// Parses and verifies a root TXT record against the pinned compressed public key, and refuses a
/// sequence below `last_seq`.
pub fn verify_root(txt: &str, pinned: &[u8; 33], last_seq: Option<u64>) -> Result<Root, TreeError> {
    if txt.len() > MAX_ENTRY_LEN {
        return Err(TreeError::TooLong);
    }
    let (content, sig) = txt.rsplit_once(" sig=").ok_or(TreeError::Root)?;
    let mut f = content.split(' ');
    if f.next() != Some("enrtree-root:v1") {
        return Err(TreeError::Root);
    }
    let field = |p: Option<&str>, k: &str| -> Result<String, TreeError> {
        p.and_then(|x| x.strip_prefix(k))
            .map(str::to_owned)
            .ok_or(TreeError::Root)
    };
    let enr_root = field(f.next(), "e=")?;
    let link_root = field(f.next(), "l=")?;
    let seq: u64 = field(f.next(), "seq=")?
        .parse()
        .map_err(|_| TreeError::Root)?;
    if f.next().is_some() {
        return Err(TreeError::Root);
    }
    let raw = b64url(sig)
        .filter(|b| b.len() == 65)
        .ok_or(TreeError::Root)?;
    let id = RecoveryId::try_from(i32::from(raw[64])).map_err(|_| TreeError::Signature)?;
    let rs =
        RecoverableSignature::from_compact(&raw[..64], id).map_err(|_| TreeError::Signature)?;
    let msg = Message::from_digest(keccak256(content.as_bytes()).0);
    let key = rs.recover_ecdsa(msg).map_err(|_| TreeError::Signature)?;
    if key.serialize() != *pinned {
        return Err(TreeError::Signature);
    }
    if let Some(last) = last_seq.filter(|l| seq < *l) {
        return Err(TreeError::Rollback { got: seq, last });
    }
    Ok(Root {
        enr_root,
        link_root,
        seq,
    })
}

/// A bounded walk: it checks each fetched entry against the name it was fetched under.
#[derive(Default)]
pub struct Walk {
    seen: HashSet<String>,
}

impl Walk {
    pub fn entry(&mut self, name: &str, text: &str) -> Result<Entry, TreeError> {
        if text.len() > MAX_ENTRY_LEN {
            return Err(TreeError::TooLong);
        }
        if entry_name(text) != name {
            return Err(TreeError::HashMismatch);
        }
        if self.seen.len() >= MAX_ENTRIES {
            return Err(TreeError::TooManyEntries);
        }
        if !self.seen.insert(name.to_owned()) {
            return Err(TreeError::Seen);
        }
        if let Some(rest) = text.strip_prefix("enrtree-branch:") {
            let kids: Vec<String> = rest
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            if kids.len() > MAX_CHILDREN {
                return Err(TreeError::TooManyChildren);
            }
            if kids
                .iter()
                .any(|k| k.len() < 12 || !k.bytes().all(|c| B32.contains(&c)))
            {
                return Err(TreeError::Entry);
            }
            Ok(Entry::Branch(kids))
        } else if text.starts_with("enrtree://") {
            Ok(Entry::Link(text.to_owned()))
        } else if text.starts_with("enr:") {
            Ok(Entry::Enr(text.to_owned()))
        } else {
            Err(TreeError::Entry)
        }
    }
}

/// `enrtree://<base32-compressed-pubkey>@<domain>` (EIP-1459).
pub fn parse_url(url: &str) -> Result<([u8; 33], String), TreeError> {
    let rest = url.strip_prefix("enrtree://").ok_or(TreeError::Url)?;
    let (key, domain) = rest.split_once('@').ok_or(TreeError::Url)?;
    if domain.is_empty() || domain.contains('/') {
        return Err(TreeError::Url);
    }
    let raw = b32_decode(key).ok_or(TreeError::Url)?;
    let pinned: [u8; 33] = raw.try_into().map_err(|_| TreeError::Url)?;
    Ok((pinned, domain.to_ascii_lowercase()))
}

fn b32_decode(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in s.bytes() {
        let v = u32::try_from(B32.iter().position(|&b| b == c.to_ascii_uppercase())?).ok()?;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// Walk a tree: `fetch(name)` returns one TXT string for `name` (the domain, or `<hash>.<domain>`).
/// Returns the accepted root sequence and the `enr:` texts of verified leaves. The root must
/// verify; an entry that cannot be fetched or is refused only costs its own subtree, and a name
/// already walked is not walked again. The walk fails when an entry failed and no leaf was found.
pub fn walk_tree(
    domain: &str,
    pinned: &[u8; 33],
    last_seq: Option<u64>,
    mut fetch: impl FnMut(&str) -> Result<String, TreeError>,
) -> Result<(u64, Vec<String>), TreeError> {
    let root = verify_root(&fetch(domain)?, pinned, last_seq)?;
    let mut walk = Walk::default();
    let mut pending = vec![root.enr_root.clone()];
    let mut enrs = Vec::new();
    let mut failed = None;
    let mut lost = 0usize;
    while let Some(name) = pending.pop() {
        if walk.seen.contains(&name) {
            continue;
        }
        let host = format!("{name}.{domain}");
        match fetch(&host).and_then(|text| walk.entry(&name, &text)) {
            Ok(Entry::Branch(kids)) => pending.extend(kids),
            Ok(Entry::Enr(t)) => enrs.push(t),
            Ok(Entry::Link(_)) => {}
            Err(TreeError::TooManyEntries) => {
                lost += 1;
                failed.get_or_insert(TreeError::TooManyEntries);
                break;
            }
            Err(e) => {
                lost += 1;
                failed.get_or_insert(e);
            }
        }
    }
    match failed {
        Some(e) if enrs.is_empty() => Err(e),
        Some(e) => {
            // a partial tree still gives peers, but the loss must show in the log
            tracing::warn!(
                target: "xone_net::enrtree",
                domain,
                found = enrs.len(),
                lost,
                first = %e,
                "DNS tree walk lost entries"
            );
            Ok((root.seq, enrs))
        }
        None => Ok((root.seq, enrs)),
    }
}

/// Decode an `enr:` record to `(node-id hex, ip, tcp, udp)`.
/// The tree signature is already checked; a malformed or incomplete ENR is skipped by the caller.
pub fn enr_endpoint(text: &str) -> Result<(String, std::net::IpAddr, u16, Option<u16>), TreeError> {
    enr_parts(text).map(|(ep, _)| ep)
}

/// Like [`enr_endpoint`], plus the fork id of the `eth` entry when the record has a valid one.
/// An `eth` value is a list, so the values are read as raw items, not as byte strings.
pub fn enr_parts(text: &str) -> Result<(Endpoint, Option<crate::eth::StatusForkId>), TreeError> {
    let raw = text
        .strip_prefix("enr:")
        .and_then(b64url)
        .ok_or(TreeError::Enr)?;
    let mut slice = raw.as_slice();
    let h = alloy_rlp::Header::decode(&mut slice).map_err(|_| TreeError::Enr)?;
    if !h.list || h.payload_length > slice.len() {
        return Err(TreeError::Enr);
    }
    let mut b = &slice[..h.payload_length];
    // [sig, seq, k1, v1, ...]: each item is (payload, whole item)
    let mut items: Vec<(&[u8], &[u8])> = Vec::new();
    while !b.is_empty() {
        let whole = b;
        let h = alloy_rlp::Header::decode(&mut b).map_err(|_| TreeError::Enr)?;
        if h.payload_length > b.len() {
            return Err(TreeError::Enr);
        }
        let (payload, rest) = b.split_at(h.payload_length);
        items.push((payload, &whole[..whole.len() - rest.len()]));
        b = rest;
    }
    if items.len() < 2 || !(items.len() - 2).is_multiple_of(2) {
        return Err(TreeError::Enr);
    }
    let (mut ip, mut tcp, mut udp, mut pk, mut eth) = (None, None, None, None, None);
    for kv in items[2..].chunks(2) {
        let k = std::str::from_utf8(kv[0].0).map_err(|_| TreeError::Enr)?;
        let v = kv[1].0;
        match k {
            "ip" if v.len() == 4 => {
                ip = Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    v[0], v[1], v[2], v[3],
                )));
            }
            "ip6" if v.len() == 16 => {
                let a: [u8; 16] = v.try_into().map_err(|_| TreeError::Enr)?;
                ip = Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(a)));
            }
            "tcp" if v.len() <= 2 => {
                tcp = Some(int_be(v));
            }
            "udp" if v.len() <= 2 => {
                udp = Some(int_be(v));
            }
            "secp256k1" if v.len() == 33 => {
                pk = Some(v.to_vec());
            }
            "eth" => eth = crate::discv4::parse_enr_eth(kv[1].1),
            _ => {}
        }
    }
    let pk = pk.ok_or(TreeError::Enr)?;
    let ip = ip.ok_or(TreeError::Enr)?;
    let tcp = tcp.ok_or(TreeError::Enr)?;
    let uncompressed = secp256k1::PublicKey::from_slice(&pk)
        .map_err(|_| TreeError::Enr)?
        .serialize_uncompressed();
    let id = uncompressed[1..]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(((id, ip, tcp, udp), eth))
}

fn int_be(v: &[u8]) -> u16 {
    v.iter().fold(0u16, |a, &b| {
        a.saturating_mul(256).saturating_add(u16::from(b))
    })
}

/// One TXT lookup on port 53, trying each `nameserver` of `/etc/resolv.conf` in order (or
/// 1.1.1.1 when there is none) until one answers.
pub fn lookup_txt(name: &str) -> Result<String, TreeError> {
    let servers: Vec<std::net::SocketAddr> = nameservers()
        .into_iter()
        .map(|ip| std::net::SocketAddr::new(ip, 53))
        .collect();
    lookup_txt_any(&servers, name, DNS_TIMEOUT)
}

/// At most this many nameservers are tried (glibc's MAXNS).
const MAX_NAMESERVERS: usize = 3;

/// [`lookup_txt_at`] on each server in order: the first answer wins, a failure (timeout, refused,
/// bad answer, no TXT) is retried once with a new query id, then moves to the next one.
pub fn lookup_txt_any(
    servers: &[std::net::SocketAddr],
    name: &str,
    timeout: std::time::Duration,
) -> Result<String, TreeError> {
    for ns in servers.iter().take(MAX_NAMESERVERS) {
        // one lost datagram is not a dead server
        for _ in 0..2 {
            if let Ok(txt) = lookup_txt_at(*ns, name, timeout) {
                return Ok(txt);
            }
        }
    }
    Err(TreeError::Dns)
}

const DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
/// Wall-clock budget of one tree walk (up to [`MAX_ENTRIES`] lookups).
const WALK_BUDGET: std::time::Duration = std::time::Duration::from_secs(300);

/// A fresh 16-bit transaction id per query: the per-process random keys of `RandomState`
/// mixed with a counter and the clock, so a spoofed answer cannot reuse a known constant.
fn query_id() -> [u8; 2] {
    use std::hash::{BuildHasher, Hasher};
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(N.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    let v = h.finish().to_be_bytes();
    [v[0], v[1]]
}

/// One TXT lookup at `ns`: over UDP, and again over TCP when the UDP answer has the TC
/// (truncated) bit set, as RFC 1035 4.2.1 / RFC 7766 ask and Go's resolver (geth) does.
pub fn lookup_txt_at(
    ns: std::net::SocketAddr,
    name: &str,
    timeout: std::time::Duration,
) -> Result<String, TreeError> {
    let q = dns_query(name, query_id());
    let any: std::net::SocketAddr = if ns.is_ipv4() {
        ([0u8, 0, 0, 0], 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = std::net::UdpSocket::bind(any).map_err(|_| TreeError::Dns)?;
    sock.set_read_timeout(Some(timeout))
        .map_err(|_| TreeError::Dns)?;
    sock.send_to(&q, ns).map_err(|_| TreeError::Dns)?;
    let mut buf = [0u8; 1500];
    let deadline = std::time::Instant::now() + timeout;
    let msg = loop {
        let left = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(TreeError::Dns)?;
        sock.set_read_timeout(Some(left))
            .map_err(|_| TreeError::Dns)?;
        let (n, from) = sock.recv_from(&mut buf).map_err(|_| TreeError::Dns)?;
        // Ignore datagrams that are not the answer to this query.
        if from == ns && is_answer(&buf[..n], &q) {
            break &buf[..n];
        }
    };
    if truncated(msg) {
        let full = tcp_exchange(ns, &q, timeout)?;
        return dns_txt_answer(&full).ok_or(TreeError::Dns);
    }
    dns_txt_answer(msg).ok_or(TreeError::Dns)
}

/// The answer to the query `q`: same id, QR set, RCODE 0 (no error) and the same question
/// (names compared without case).
fn is_answer(msg: &[u8], q: &[u8]) -> bool {
    msg.len() >= q.len()
        && q.len() >= 12
        && msg[0..2] == q[0..2]
        && msg[2] & 0x80 != 0
        && msg[3] & 0x0f == 0
        && msg[4..6] == q[4..6]
        && msg[12..q.len()].eq_ignore_ascii_case(&q[12..])
}

/// The TC bit of the header flags.
fn truncated(msg: &[u8]) -> bool {
    msg.len() >= 3 && msg[2] & 0x02 != 0
}

/// One query over TCP: both messages carry a two-byte length prefix (RFC 1035 4.2.2). `timeout`
/// bounds the whole exchange, not each read: a server that drips one byte at a time cannot hold it.
fn tcp_exchange(
    ns: std::net::SocketAddr,
    q: &[u8],
    timeout: std::time::Duration,
) -> Result<Vec<u8>, TreeError> {
    use std::io::{Read, Write};
    let deadline = std::time::Instant::now() + timeout;
    let left = || {
        deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(TreeError::Dns)
    };
    let mut s = std::net::TcpStream::connect_timeout(&ns, timeout).map_err(|_| TreeError::Dns)?;
    s.set_write_timeout(Some(left()?))
        .map_err(|_| TreeError::Dns)?;
    let len = u16::try_from(q.len()).map_err(|_| TreeError::Dns)?;
    let mut framed = len.to_be_bytes().to_vec();
    framed.extend_from_slice(q);
    s.write_all(&framed).map_err(|_| TreeError::Dns)?;
    let mut read_full = |buf: &mut [u8]| -> Result<(), TreeError> {
        let mut got = 0;
        while got < buf.len() {
            s.set_read_timeout(Some(left()?))
                .map_err(|_| TreeError::Dns)?;
            match s.read(&mut buf[got..]) {
                Ok(0) | Err(_) => return Err(TreeError::Dns),
                Ok(n) => got += n,
            }
        }
        Ok(())
    };
    let mut lb = [0u8; 2];
    read_full(&mut lb)?;
    let mut msg = vec![0u8; usize::from(u16::from_be_bytes(lb))];
    read_full(&mut msg)?;
    if !is_answer(&msg, q) {
        return Err(TreeError::Dns);
    }
    Ok(msg)
}

fn nameservers() -> Vec<std::net::IpAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").ok();
    parse_nameservers(text.as_deref())
}

/// The `nameserver` lines of a resolv.conf, in order; 1.1.1.1 when there is none.
fn parse_nameservers(text: Option<&str>) -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    for line in text.into_iter().flat_map(str::lines) {
        let mut words = line.split_whitespace();
        if words.next() == Some("nameserver") {
            // An IPv6 address may carry a zone (`fe80::1%eth0`); that form is skipped.
            if let Some(Ok(ip)) = words.next().map(str::parse::<std::net::IpAddr>) {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    if out.is_empty() {
        out.push(std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)));
    }
    out
}

fn dns_query(name: &str, id: [u8; 2]) -> Vec<u8> {
    let mut q = vec![
        id[0], id[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for lab in name.trim_end_matches('.').split('.') {
        let b = lab.as_bytes();
        q.push(u8::try_from(b.len()).unwrap_or(0));
        q.extend_from_slice(b);
    }
    q.push(0);
    q.extend_from_slice(&[0x00, 0x10, 0x00, 0x01]); // TXT IN
    q
}

/// The TXT text of the answer: the first record that is a tree entry (`enrtree-root:v1`,
/// `enrtree-branch:`, `enrtree://`, `enr:`), else the first non-empty one. A name can hold other
/// TXT records (SPF, site verification) before the tree root.
fn dns_txt_answer(msg: &[u8]) -> Option<String> {
    let mut all = dns_txt_records(msg)?;
    let i = all
        .iter()
        .position(|t| t.starts_with("enrtree") || t.starts_with("enr:"))
        .unwrap_or(0);
    (i < all.len()).then(|| all.swap_remove(i))
}

fn dns_txt_records(msg: &[u8]) -> Option<Vec<String>> {
    let mut found = Vec::new();
    if msg.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes(msg[4..6].try_into().ok()?);
    let an = u16::from_be_bytes(msg[6..8].try_into().ok()?);
    let mut i = 12usize;
    for _ in 0..qd {
        i = skip_name(msg, i)?;
        i = i.checked_add(4)?;
    }
    for _ in 0..an {
        i = skip_name(msg, i)?;
        if i + 10 > msg.len() {
            return None;
        }
        let typ = u16::from_be_bytes(msg[i..i + 2].try_into().ok()?);
        let rdlen = usize::from(u16::from_be_bytes(msg[i + 8..i + 10].try_into().ok()?));
        i += 10;
        if typ == 16 && i + rdlen <= msg.len() {
            // TXT: length-prefixed character strings
            let mut out = String::new();
            let mut j = i;
            let end = i + rdlen;
            while j < end {
                let n = usize::from(msg[j]);
                j += 1;
                if j + n > end {
                    break;
                }
                out.push_str(std::str::from_utf8(&msg[j..j + n]).ok()?);
                j += n;
            }
            if !out.is_empty() {
                found.push(out);
            }
        }
        i += rdlen;
    }
    Some(found)
}

fn skip_name(msg: &[u8], mut i: usize) -> Option<usize> {
    loop {
        if i >= msg.len() {
            return None;
        }
        let l = msg[i];
        if l & 0xc0 == 0xc0 {
            return i.checked_add(2);
        }
        if l == 0 {
            return i.checked_add(1);
        }
        i = i.checked_add(1 + usize::from(l))?;
    }
}

/// One resolved endpoint: ENR text, address, TCP port, UDP port.
pub type Endpoint = (String, std::net::IpAddr, u16, Option<u16>);

/// Resolve one enrtree URL to candidate endpoints. Does not dial. Keeps only the records whose
/// `eth` entry (`None` when absent) `accept` takes.
pub fn resolve_url_with(
    url: &str,
    last_seq: Option<u64>,
    accept: impl Fn(Option<crate::eth::StatusForkId>) -> bool,
) -> Result<(u64, Vec<Endpoint>), TreeError> {
    let (pinned, domain) = parse_url(url)?;
    // a slow resolver cannot hold the discovery loop: the whole walk has a wall-clock budget
    let end = std::time::Instant::now() + WALK_BUDGET;
    let (seq, enrs) = walk_tree(&domain, &pinned, last_seq, |n| {
        if std::time::Instant::now() >= end {
            return Err(TreeError::Dns);
        }
        lookup_txt(n)
    })?;
    let mut out = Vec::new();
    for t in enrs {
        if let Ok((ep, eth)) = enr_parts(&t) {
            if accept(eth) {
                out.push(ep);
            }
        }
    }
    Ok((seq, out))
}

/// The text form of a signed ENR (EIP-778): `enr:` and the record in unpadded base64url, as geth
/// `admin_nodeInfo` shows it.
pub fn enr_text(record: &[u8]) -> String {
    format!("enr:{}", b64url_encode(record))
}

fn b64url_encode(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = c.iter().fold(0u32, |a, &x| (a << 8) | u32::from(x)) << (8 * (3 - c.len()));
        for i in 0..=c.len() {
            out.push(char::from(A[idx((n >> (18 - 6 * i)) & 63)]));
        }
    }
    out
}

/// Compressed secp256k1 public key of a 32-byte tree signing secret.
pub fn public_key(secret: &[u8; 32]) -> Result<[u8; 33], TreeError> {
    let sk = SecretKey::from_secret_bytes(*secret).map_err(|_| TreeError::Key)?;
    Ok(sk.public_key().serialize())
}

/// `enrtree://<base32-compressed-pubkey>@<domain>` (EIP-1459).
pub fn tree_url(pubkey: &[u8; 33], domain: &str) -> String {
    format!(
        "enrtree://{}@{}",
        base32(pubkey),
        domain.to_ascii_lowercase()
    )
}

/// Signs a root TXT record the way [`verify_root`] checks it.
pub fn sign_root(
    secret: &[u8; 32],
    enr_root: &str,
    link_root: &str,
    seq: u64,
) -> Result<String, TreeError> {
    let sk = SecretKey::from_secret_bytes(*secret).map_err(|_| TreeError::Key)?;
    let content = format!("enrtree-root:v1 e={enr_root} l={link_root} seq={seq}");
    let msg = Message::from_digest(keccak256(content.as_bytes()).0);
    let (id, sig) = RecoverableSignature::sign_ecdsa_recoverable(msg, &sk).serialize_compact();
    let rec = u8::from(id);
    let mut raw = sig.to_vec();
    raw.push(rec);
    Ok(format!("{content} sig={}", b64url_encode(&raw)))
}

/// A signed EIP-1459 tree: the apex root and every named child entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTree {
    pub url: String,
    pub seq: u64,
    /// The signed `enrtree-root:v1` TXT record (published at the apex).
    pub root: String,
    /// Child records as `(name, text)`, published at `<name>.<domain>`.
    pub records: Vec<(String, String)>,
}

fn subtree(leaves: &[String]) -> Result<(String, Vec<(String, String)>), TreeError> {
    if leaves.iter().any(|t| t.len() > MAX_ENTRY_LEN) {
        return Err(TreeError::TooLong);
    }
    // a repeated text would be one name listed twice
    let mut uniq = HashSet::new();
    let leaves: Vec<String> = leaves
        .iter()
        .filter(|t| uniq.insert(t.as_str()))
        .cloned()
        .collect();
    if leaves.is_empty() {
        let text = "enrtree-branch:".to_owned();
        let name = entry_name(&text);
        return Ok((name.clone(), vec![(name, text)]));
    }
    if leaves.len() == 1 {
        let text = leaves[0].clone();
        let name = entry_name(&text);
        return Ok((name.clone(), vec![(name, text)]));
    }
    let mut records = Vec::new();
    let mut names = Vec::new();
    for text in &leaves {
        let name = entry_name(text);
        records.push((name.clone(), text.clone()));
        names.push(name);
    }
    loop {
        if names.len() <= MAX_CHILDREN {
            let text = format!("enrtree-branch:{}", names.join(","));
            if text.len() > MAX_ENTRY_LEN {
                return Err(TreeError::TooLong);
            }
            let name = entry_name(&text);
            records.push((name.clone(), text));
            return Ok((name, records));
        }
        let mut next = Vec::new();
        for chunk in names.chunks(MAX_CHILDREN) {
            let text = format!("enrtree-branch:{}", chunk.join(","));
            if text.len() > MAX_ENTRY_LEN {
                return Err(TreeError::TooLong);
            }
            let name = entry_name(&text);
            records.push((name.clone(), text));
            next.push(name);
        }
        names = next;
    }
}

/// Builds and signs a tree from `enr:` records and optional `enrtree://` links.
/// The result verifies with [`verify_root`] and [`walk_tree`].
pub fn build_signed_tree(
    enrs: &[String],
    links: &[String],
    seq: u64,
    secret: &[u8; 32],
    domain: &str,
) -> Result<SignedTree, TreeError> {
    if domain.is_empty() || domain.contains('/') {
        return Err(TreeError::Url);
    }
    if enrs.len().saturating_add(links.len()) > MAX_ENTRIES {
        return Err(TreeError::TooManyEntries);
    }
    for t in enrs {
        if !t.starts_with("enr:") {
            return Err(TreeError::Entry);
        }
    }
    for t in links {
        if !t.starts_with("enrtree://") {
            return Err(TreeError::Entry);
        }
    }
    let (enr_root, mut records) = subtree(enrs)?;
    let (link_root, link_records) = subtree(links)?;
    records.extend(link_records);
    let root = sign_root(secret, &enr_root, &link_root, seq)?;
    let pk = public_key(secret)?;
    Ok(SignedTree {
        url: tree_url(&pk, domain),
        seq,
        root,
        records,
    })
}

/// A BIND-style zone snippet: apex TXT plus one TXT per child. Publishing these
/// records is the remaining operator step.
pub fn zone_file(tree: &SignedTree, domain: &str) -> String {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let mut out = format!(
        "; enrtree {url}\n; seq {seq}\n",
        url = tree.url,
        seq = tree.seq
    );
    out.push_str(&format!(
        "{domain}. 60 IN TXT \"{root}\"\n",
        root = tree.root
    ));
    for (name, text) in &tree.records {
        // DNS TXT strings are at most 255 bytes; split longer entries.
        let quoted = txt_chunks(text);
        out.push_str(&format!("{name}.{domain}. 60 IN TXT {quoted}\n"));
    }
    out
}

fn txt_chunks(text: &str) -> String {
    if text.len() <= 255 {
        return format!("\"{text}\"");
    }
    text.as_bytes()
        .chunks(255)
        .map(|c| format!("\"{}\"", String::from_utf8_lossy(c)))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::SecretKey;

    fn idx(x: u32) -> usize {
        super::idx(x)
    }

    fn b64(b: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for c in b.chunks(3) {
            let n = c.iter().fold(0u32, |a, &x| (a << 8) | u32::from(x)) << (8 * (3 - c.len()));
            for i in 0..=c.len() {
                out.push(char::from(A[idx((n >> (18 - 6 * i)) & 63)]));
            }
        }
        out
    }

    /// our ENR carries `eth`, a record with an `eth` list decodes (a byte-string-only
    /// reader refused it), and the filter sees the fork id; a record without `eth` gives `None`.
    #[test]
    fn tcp_exchange_has_one_deadline_for_the_whole_answer() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let ns = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut q = [0u8; 64];
            let _ = c.read(&mut q);
            let _ = c.write_all(&[0, 40]);
            // one byte every 200 ms: each read is within the timeout, the whole is not
            for _ in 0..40 {
                std::thread::sleep(std::time::Duration::from_millis(200));
                if c.write_all(&[0]).is_err() {
                    return;
                }
            }
        });
        let t = std::time::Instant::now();
        let r = tcp_exchange(ns, &[1, 2, 3], std::time::Duration::from_millis(600));
        assert!(r.is_err());
        assert!(
            t.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            t.elapsed()
        );
    }

    /// Generated drip rate and deadline: a server that sends a byte every `timeout / k` ms never
    /// holds the exchange past the one deadline.
    #[test]
    fn tcp_exchange_deadline_holds_for_any_drip_rate() {
        use std::io::{Read, Write};
        use std::time::{Duration, Instant};
        let mut runner = proptest::test_runner::TestRunner::new(
            proptest::prelude::ProptestConfig::with_cases(6),
        );
        runner
            .run(&(150u64..300, 2u64..5), |(t, k)| {
                let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let ns = l.local_addr().unwrap();
                let gap = Duration::from_millis(t / k);
                std::thread::spawn(move || {
                    let (mut c, _) = l.accept().unwrap();
                    let mut q = [0u8; 64];
                    let _ = c.read(&mut q);
                    let _ = c.write_all(&[0, 200]);
                    for _ in 0..200 {
                        std::thread::sleep(gap);
                        if c.write_all(&[0]).is_err() {
                            return;
                        }
                    }
                });
                let start = Instant::now();
                let r = tcp_exchange(ns, &[1, 2, 3], Duration::from_millis(t));
                proptest::prop_assert!(r.is_err());
                proptest::prop_assert!(
                    start.elapsed() < Duration::from_millis(t + 400),
                    "{:?}",
                    start.elapsed()
                );
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn enr_eth_entry_round_trips_through_the_tree_reader() {
        let addr = "203.0.113.9:30303".parse().unwrap();
        let mut d = crate::discv4::Discv4::new(
            SecretKey::from_secret_bytes([3u8; 32]).unwrap(),
            addr,
            30303,
        );
        let enr = |d: &crate::discv4::Discv4| format!("enr:{}", b64(&d.local_enr()));
        // the text `admin_nodeInfo.enr` shows is the same record
        assert_eq!(enr_text(&d.local_enr()), enr(&d));
        let (ep, eth) = enr_parts(&enr(&d)).unwrap();
        assert_eq!((ep.1, ep.2), (addr.ip(), 30303));
        assert_eq!(eth, None);
        let f = crate::eth::StatusForkId {
            hash: [0xfc, 0x64, 0xec, 0x04],
            next: 1_150_000,
        };
        d.set_eth_fork(Some(f));
        let (ep2, eth) = enr_parts(&enr(&d)).unwrap();
        assert_eq!(ep2, ep);
        assert_eq!(eth, Some(f));
        assert_eq!(enr_endpoint(&enr(&d)).unwrap(), ep);
    }

    fn signed(sk: &SecretKey, e: &str, l: &str, seq: u64) -> String {
        let content = format!("enrtree-root:v1 e={e} l={l} seq={seq}");
        let msg = Message::from_digest(keccak256(content.as_bytes()).0);
        let (id, sig) = RecoverableSignature::sign_ecdsa_recoverable(msg, sk).serialize_compact();
        let mut raw = sig.to_vec();
        raw.push(u8::from(id));
        format!("{content} sig={}", b64(&raw))
    }

    fn keys() -> (SecretKey, [u8; 33], [u8; 33]) {
        let a = SecretKey::from_secret_bytes([7u8; 32]).unwrap();
        let b = SecretKey::from_secret_bytes([9u8; 32]).unwrap();
        (a, a.public_key().serialize(), b.public_key().serialize())
    }

    #[test]
    fn a_valid_rotated_root_is_accepted_and_a_bad_one_is_refused() {
        let (sk, pk, other) = keys();
        let r = signed(
            &sk,
            "AAAAAAAAAAAAAAAAAAAAAAAAAA",
            "BBBBBBBBBBBBBBBBBBBBBBBBBB",
            5,
        );
        assert_eq!(verify_root(&r, &pk, Some(4)).unwrap().seq, 5);
        assert_eq!(verify_root(&r, &pk, Some(5)).unwrap().seq, 5);
        assert_eq!(
            verify_root(&r, &pk, Some(6)),
            Err(TreeError::Rollback { got: 5, last: 6 })
        );
        assert_eq!(verify_root(&r, &other, None), Err(TreeError::Signature));
        let tampered = r.replace("seq=5", "seq=9");
        assert_eq!(verify_root(&tampered, &pk, None), Err(TreeError::Signature));
        assert_eq!(
            verify_root("enrtree-root:v1 e=x", &pk, None),
            Err(TreeError::Root)
        );
        assert_eq!(
            verify_root(&"x".repeat(600), &pk, None),
            Err(TreeError::TooLong)
        );
    }

    #[test]
    fn entries_must_match_their_name_and_limits_hold() {
        let kid = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let branch = format!("enrtree-branch:{kid},{kid}");
        let mut w = Walk::default();
        assert_eq!(
            w.entry(&entry_name(&branch), &branch),
            Ok(Entry::Branch(vec![kid.into(), kid.into()]))
        );
        // the same name again is a cycle or a duplicate
        assert_eq!(w.entry(&entry_name(&branch), &branch), Err(TreeError::Seen));
        assert_eq!(
            w.entry("WRONGNAMEWRONGNAMEWRONGNAME", "enr:abc"),
            Err(TreeError::HashMismatch)
        );
        let big = format!("enr:{}", "a".repeat(MAX_ENTRY_LEN));
        assert_eq!(w.entry(&entry_name(&big), &big), Err(TreeError::TooLong));
        let many = format!("enrtree-branch:{}", vec![kid; MAX_CHILDREN + 1].join(","));
        assert_eq!(
            Walk::default().entry(&entry_name(&many), &many),
            Err(TreeError::TooManyChildren)
        );
        let enr = "enr:-abc";
        assert_eq!(
            Walk::default().entry(&entry_name(enr), enr),
            Ok(Entry::Enr(enr.into()))
        );
        let junk = "hello";
        assert_eq!(
            Walk::default().entry(&entry_name(junk), junk),
            Err(TreeError::Entry)
        );
    }

    #[test]
    fn a_walk_stops_at_the_entry_limit() {
        let mut w = Walk::default();
        for i in 0..MAX_ENTRIES {
            let t = format!("enr:{i}");
            w.entry(&entry_name(&t), &t).unwrap();
        }
        let t = "enr:last";
        assert_eq!(w.entry(&entry_name(t), t), Err(TreeError::TooManyEntries));
    }

    /// A TXT answer for the query `q`, with the TC bit if `tc`.
    fn answer(q: &[u8], txt: &str, tc: bool) -> Vec<u8> {
        let mut m = q.to_vec();
        m[2] = 0x81 | if tc { 0x02 } else { 0 };
        m[3] = 0x80;
        m[7] = 1; // ANCOUNT
        m.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x10, 0x00, 0x01, 0, 0, 0, 60]);
        let rd: Vec<u8> = std::iter::once(u8::try_from(txt.len()).unwrap())
            .chain(txt.bytes())
            .collect();
        m.extend_from_slice(&u16::try_from(rd.len()).unwrap().to_be_bytes());
        m.extend_from_slice(&rd);
        m
    }

    /// A DNS server on 127.0.0.1: UDP answers `udp_txt` (truncated if `tc`), TCP answers
    /// `tcp_txt` once.
    fn server(udp_txt: &'static str, tc: bool, tcp_txt: &'static str) -> std::net::SocketAddr {
        use std::io::{Read, Write};
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp.local_addr().unwrap();
        let udp = std::net::UdpSocket::bind(addr).unwrap();
        std::thread::spawn(move || {
            let mut b = [0u8; 512];
            if let Ok((n, from)) = udp.recv_from(&mut b) {
                let _ = udp.send_to(&answer(&b[..n], udp_txt, tc), from);
            }
        });
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = tcp.accept() {
                let mut lb = [0u8; 2];
                s.read_exact(&mut lb).unwrap();
                let mut q = vec![0u8; usize::from(u16::from_be_bytes(lb))];
                s.read_exact(&mut q).unwrap();
                let a = answer(&q, tcp_txt, false);
                let mut out = u16::try_from(a.len()).unwrap().to_be_bytes().to_vec();
                out.extend_from_slice(&a);
                s.write_all(&out).unwrap();
            }
        });
        addr
    }

    /// an SPF record before the root record does not hide the root.
    #[test]
    fn the_tree_record_is_picked_among_other_txt_records() {
        let q = dns_query("example.org", [1, 2]);
        let mut m = answer(&q, "v=spf1 -all", false);
        m[7] = 2;
        let txt = "enrtree-root:v1 e=X";
        m.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x10, 0x00, 0x01, 0, 0, 0, 60]);
        let rd: Vec<u8> = std::iter::once(u8::try_from(txt.len()).unwrap())
            .chain(txt.bytes())
            .collect();
        m.extend_from_slice(&u16::try_from(rd.len()).unwrap().to_be_bytes());
        m.extend_from_slice(&rd);
        assert_eq!(dns_txt_answer(&m).as_deref(), Some(txt));
        // with no tree record the first one is still returned
        assert_eq!(
            dns_txt_answer(&answer(&q, "other", false)).as_deref(),
            Some("other")
        );
    }

    /// ids vary per query; another id, an error RCODE or another question is not the answer.
    #[test]
    fn an_answer_must_match_the_id_rcode_and_question() {
        let ids: Vec<_> = (0..8).map(|_| query_id()).collect();
        assert!(ids.iter().any(|i| *i != ids[0]), "{ids:?}");
        let q = dns_query("example.org", [7, 9]);
        let good = answer(&q, "enrtree-root:v1", false);
        assert!(is_answer(&good, &q));
        let mut other_id = good.clone();
        other_id[1] ^= 1;
        assert!(!is_answer(&other_id, &q));
        let mut servfail = good.clone();
        servfail[3] |= 2;
        assert!(!is_answer(&servfail, &q));
        let other_q = answer(&dns_query("example.com", [7, 9]), "enrtree-root:v1", false);
        assert!(!is_answer(&other_q, &q));
        let upper = answer(&dns_query("EXAMPLE.org", [7, 9]), "enrtree-root:v1", false);
        assert!(is_answer(&upper, &q));
    }

    #[test]
    fn a_udp_answer_is_used_as_is() {
        let ns = server("enrtree-root:v1 udp", false, "unused");
        let got = lookup_txt_at(ns, "example.org", std::time::Duration::from_secs(5));
        assert_eq!(got.ok().as_deref(), Some("enrtree-root:v1 udp"));
    }

    /// a truncated UDP answer is asked again over TCP and the full answer wins.
    #[test]
    fn a_truncated_udp_answer_is_retried_over_tcp() {
        let ns = server("partial", true, "enrtree-root:v1 full");
        let got = lookup_txt_at(ns, "example.org", std::time::Duration::from_secs(5));
        assert_eq!(got.ok().as_deref(), Some("enrtree-root:v1 full"));
    }

    #[test]
    fn a_truncated_answer_with_no_tcp_server_fails() {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let ns = udp.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut b = [0u8; 512];
            if let Ok((n, from)) = udp.recv_from(&mut b) {
                let _ = udp.send_to(&answer(&b[..n], "partial", true), from);
            }
        });
        let got = lookup_txt_at(ns, "example.org", std::time::Duration::from_secs(2));
        assert!(matches!(got, Err(TreeError::Dns)));
    }

    #[test]
    fn resolv_conf_nameservers_in_order() {
        let ips = parse_nameservers(Some(
            "# c\nsearch x\nnameserver 10.0.0.1\nnameserver\t::1\nnameserver bad\nnameserver 10.0.0.1\n",
        ));
        assert_eq!(
            ips,
            vec![
                "10.0.0.1".parse::<std::net::IpAddr>().unwrap(),
                "::1".parse().unwrap()
            ]
        );
        assert_eq!(
            parse_nameservers(None),
            vec!["1.1.1.1".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(parse_nameservers(Some("search x\n")).len(), 1);
    }

    /// a first nameserver that never answers does not stop the lookup.
    #[test]
    fn a_silent_first_nameserver_falls_back_to_the_next() {
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let good = server("enrtree-root:v1 second", false, "unused");
        let got = lookup_txt_any(
            &[dead.local_addr().unwrap(), good],
            "example.org",
            std::time::Duration::from_millis(500),
        );
        assert_eq!(got.ok().as_deref(), Some("enrtree-root:v1 second"));
        drop(dead);
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let got = lookup_txt_any(
            &[dead.local_addr().unwrap()],
            "example.org",
            std::time::Duration::from_millis(200),
        );
        assert!(matches!(got, Err(TreeError::Dns)));
    }

    #[test]
    fn base32_of_a_known_value() {
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(entry_name("x").len(), 26);
    }

    #[test]
    fn a_built_tree_verifies_and_walks_back_to_the_same_enrs() {
        let secret = [7u8; 32];
        let pk = public_key(&secret).unwrap();
        let enrs: Vec<String> = (0..20).map(|i| format!("enr:node-{i}")).collect();
        let links = vec![
            "enrtree://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@other.example"
                .to_owned(),
        ];
        let tree = build_signed_tree(&enrs, &links, 3, &secret, "nodes.example.org").unwrap();
        assert_eq!(tree.seq, 3);
        let (pinned, domain) = parse_url(&tree.url).unwrap();
        assert_eq!(pinned, pk);
        assert_eq!(domain, "nodes.example.org");
        assert_eq!(verify_root(&tree.root, &pk, Some(2)).unwrap().seq, 3);

        let mut zone: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        zone.insert(domain.clone(), tree.root.clone());
        for (name, text) in &tree.records {
            zone.insert(format!("{name}.{domain}"), text.clone());
        }
        let (seq, got) = walk_tree(&domain, &pk, Some(2), |n| {
            zone.get(n).cloned().ok_or(TreeError::Dns)
        })
        .unwrap();
        assert_eq!(seq, 3);
        let mut got = got;
        let mut want = enrs;
        got.sort();
        want.sort();
        assert_eq!(got, want);
        assert!(
            zone_file(&tree, &domain).contains(&tree.root),
            "the zone file carries the signed root"
        );
    }

    /// forged DNS answers (another key's root, a swapped leaf, an older root) are refused
    /// by the tree's own signature and hashes, with no DNSSEC.
    #[test]
    fn forged_dns_answers_are_refused_without_dnssec() {
        let secret = [7u8; 32];
        let pk = public_key(&secret).unwrap();
        let enrs: Vec<String> = (0..5).map(|i| format!("enr:node-{i}")).collect();
        let tree = build_signed_tree(&enrs, &[], 4, &secret, "nodes.example.org").unwrap();
        let domain = "nodes.example.org".to_owned();
        let mut zone: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        zone.insert(domain.clone(), tree.root.clone());
        for (name, text) in &tree.records {
            zone.insert(format!("{name}.{domain}"), text.clone());
        }
        let walk = |zone: &std::collections::HashMap<String, String>, last| {
            walk_tree(&domain, &pk, last, |n| {
                zone.get(n).cloned().ok_or(TreeError::Dns)
            })
        };
        assert_eq!(walk(&zone, None).unwrap().1.len(), 5);

        // A root signed by an attacker key with the same layout.
        let evil = build_signed_tree(&enrs, &[], 9, &[9u8; 32], "nodes.example.org").unwrap();
        let mut z = zone.clone();
        z.insert(domain.clone(), evil.root.clone());
        assert_eq!(walk(&z, None), Err(TreeError::Signature));

        // A leaf replaced by the attacker's record under the honest name.
        let mut z = zone.clone();
        let leaf = tree
            .records
            .iter()
            .find(|(_, t)| t.starts_with("enr:"))
            .unwrap();
        z.insert(format!("{}.{domain}", leaf.0), "enr:attacker".into());
        let got = walk(&z, None).unwrap().1;
        assert_eq!(got.len(), 4);
        assert!(!got.contains(&"enr:attacker".to_owned()));

        // Replaying this (older) root after a newer one was accepted.
        assert!(matches!(
            walk(&zone, Some(5)),
            Err(TreeError::Rollback { got: 4, last: 5 })
        ));
    }

    /// one lost or bad entry costs that subtree, not the walk; a repeated ENR is listed once.
    #[test]
    fn one_failed_entry_does_not_discard_the_rest_of_the_tree() {
        let secret = [7u8; 32];
        let pk = public_key(&secret).unwrap();
        let domain = "nodes.example.org";
        let zone_of = |t: &SignedTree| {
            let mut z = std::collections::HashMap::new();
            z.insert(domain.to_owned(), t.root.clone());
            for (name, text) in &t.records {
                z.insert(format!("{name}.{domain}"), text.clone());
            }
            z
        };
        let enrs: Vec<String> = (0..50).map(|i| format!("enr:node-{i}")).collect();
        let tree = build_signed_tree(&enrs, &[], 1, &secret, domain).unwrap();
        let lost = format!("{}.{domain}", entry_name("enr:node-17"));
        let zone = zone_of(&tree);
        let (_, got) = walk_tree(domain, &pk, None, |n| {
            if n == lost {
                return Err(TreeError::Dns);
            }
            zone.get(n).cloned().ok_or(TreeError::Dns)
        })
        .unwrap();
        assert_eq!(got.len(), 49);
        assert!(!got.contains(&"enr:node-17".to_owned()));

        let twice = vec!["enr:a".to_owned(), "enr:b".to_owned(), "enr:a".to_owned()];
        let tree = build_signed_tree(&twice, &[], 1, &secret, domain).unwrap();
        let zone = zone_of(&tree);
        let (_, mut got) = walk_tree(domain, &pk, None, |n| {
            zone.get(n).cloned().ok_or(TreeError::Dns)
        })
        .unwrap();
        got.sort();
        assert_eq!(got, ["enr:a", "enr:b"]);

        // a branch that names the same child twice: walked once, not refused
        let leaf = "enr:x".to_owned();
        let branch = format!("enrtree-branch:{},{}", entry_name(&leaf), entry_name(&leaf));
        let root = sign_root(
            &secret,
            &entry_name(&branch),
            &entry_name("enrtree-branch:"),
            2,
        )
        .unwrap();
        let mut zone = std::collections::HashMap::new();
        zone.insert(domain.to_owned(), root);
        zone.insert(format!("{}.{domain}", entry_name(&branch)), branch);
        zone.insert(format!("{}.{domain}", entry_name(&leaf)), leaf.clone());
        let (_, got) = walk_tree(domain, &pk, None, |n| {
            zone.get(n).cloned().ok_or(TreeError::Dns)
        })
        .unwrap();
        assert_eq!(got, [leaf]);
    }

    #[test]
    fn an_empty_tree_still_has_a_verifiable_root() {
        let secret = [7u8; 32];
        let pk = public_key(&secret).unwrap();
        let tree = build_signed_tree(&[], &[], 1, &secret, "empty.example").unwrap();
        assert_eq!(verify_root(&tree.root, &pk, None).unwrap().seq, 1);
        let (seq, enrs) = walk_tree("empty.example", &pk, None, |n| {
            if n == "empty.example" {
                Ok(tree.root.clone())
            } else {
                let name = n.strip_suffix(".empty.example").unwrap();
                tree.records
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, t)| t.clone())
                    .ok_or(TreeError::Dns)
            }
        })
        .unwrap();
        assert_eq!((seq, enrs), (1, vec![]));
    }
}
