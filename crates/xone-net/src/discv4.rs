//! Discovery v4 with the XDC ping: UDP packets signed with the node key, ping as packet type 5
//! by default. With [`Discv4::with_standard_ping`], type 5 is an ENR request and is answered
//! with a signed ENR (Hive / public discv4). Sans-IO: [`Discv4`] takes datagrams and a clock and writes datagrams to a
//! [`Transport`], so it runs over a fake network in tests and over a `UdpSocket` in the node.
//! geth-XDC: `p2p/discover/v4wire/v4wire.go:38-53` (types, `UseXDCPing`), `:113-114`
//! (`MaxNeighbors` 12), `:215-300` (packet frame), `p2p/discover/v4_udp.go:52-64` (timeouts,
//! 1280-byte packets), `:596-630` (bond, relay rules), `:672-784` (ping, pong, findnode),
//! `p2p/discover/table.go:45-56` (17 buckets of 16).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use alloy_primitives::{keccak256, Bytes, B256, B512};
use alloy_rlp::{Decodable, Encodable, RlpEncodable};
use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{Message, SecretKey};

use crate::rlpx::{peer_id, PeerId};

pub const PING_XDC: u8 = 5;
const PING: u8 = 1;
const PONG: u8 = 2;
const FINDNODE: u8 = 3;
const NEIGHBORS: u8 = 4;
/// Public discv4 ENR request (same numeric type as [`PING_XDC`]). Used only when
/// [`Discv4::with_standard_ping`] is on; the default still treats type 5 as the XDC ping.
const ENR_REQUEST: u8 = 5;
const ENR_RESPONSE: u8 = 6;

pub const MAX_PACKET: usize = 1280;
pub const MAX_NEIGHBORS: usize = 12;
/// Seconds a packet we send stays valid (`v4_udp.go:53`).
pub const EXPIRATION_S: u64 = 20;
/// How long a ping or findnode waits for its reply (`v4_udp.go:52`).
pub const RESP_TIMEOUT_MS: u64 = 500;
pub const BUCKET_SIZE: usize = 16;
const BUCKETS: usize = 17;
/// Log distance of the closest bucket (`table.go:51-53`: 256 - 17).
const MIN_DISTANCE: usize = 239;
/// Pings and findnodes in flight; more are dropped, not queued.
pub const MAX_PENDING: usize = 256;
/// Of [`MAX_PENDING`], the pings that answer an inbound Ping from a stranger (bond-back) may hold
/// at most this many, so a stream of Pings from new keys cannot take the slots that
/// revalidation and Neighbors need.
pub const MAX_BOND_BACK: usize = MAX_PENDING / 4;
/// Bond-back pings in flight to one public subnet ([`subnet`]: /24, /48).
pub const MAX_BOND_BACK_PER_SUBNET: usize = 8;
/// How long a pong keeps proving an endpoint (geth `v4_udp.go` `bondExpiration`). An older bond
/// no longer authorizes a FindNode reply, and a ping from that node is answered with a new ping.
pub const BOND_EXPIRATION_MS: u64 = 24 * 60 * 60 * 1000;
/// Bonds kept outside the table (geth keeps them in its node database): a pong proves an
/// endpoint even when the subnet limits or a full bucket keep the node out of the table.
pub const MAX_BONDS: usize = 4_096;
/// A table entry not proven for this long is due for revalidation (one probe per call of
/// [`Discv4::revalidate`]).
pub const REVALIDATE_MS: u64 = 30_000;
/// Unanswered revalidation pings after which an entry is dropped for a replacement.
pub const MAX_FAILS: u8 = 3;
/// Verified nodes kept per bucket for when a member dies (geth `table.go` `maxReplacements`).
pub const MAX_REPLACEMENTS: usize = 10;
/// Public entries one subnet ([`subnet`]) may hold in one bucket and in the whole table (geth
/// `p2p/discover/table.go` `bucketIPLimit`, `tableIPLimit`).
pub const BUCKET_SUBNET_LIMIT: usize = 2;
pub const TABLE_SUBNET_LIMIT: usize = 10;
const HEAD: usize = 32 + 65;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DiscError {
    #[error("packet too small or too large ({0} bytes)")]
    Size(usize),
    #[error("bad hash")]
    BadHash,
    #[error("bad signature")]
    BadSignature,
    #[error("unknown packet type {0}")]
    UnknownType(u8),
    #[error("packet type {0} is not supported (no ENR)")]
    Unsupported(u8),
    #[error("rlp: {0}")]
    Rlp(String),
    #[error("expired")]
    Expired,
    #[error("unsolicited reply")]
    Unsolicited,
    #[error("unknown node (no endpoint proof)")]
    UnknownNode,
    #[error("packet from ourselves")]
    SelfPacket,
    #[error("sender outside --netrestrict")]
    Restricted,
    #[error("sender not on the node allowlist")]
    NotAllowed,
}

impl From<alloy_rlp::Error> for DiscError {
    fn from(e: alloy_rlp::Error) -> Self {
        DiscError::Rlp(e.to_string())
    }
}

/// An endpoint on the wire: `[ip, udp, tcp]`, `ip` of 4 or 16 bytes.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable)]
pub struct Endpoint {
    pub ip: Bytes,
    pub udp: u16,
    pub tcp: u16,
}

impl Endpoint {
    /// The IP of the endpoint: 4 or 16 bytes, else `None`.
    pub fn ip_addr(&self) -> Option<IpAddr> {
        match self.ip.len() {
            4 => <[u8; 4]>::try_from(self.ip.as_ref()).ok().map(IpAddr::from),
            16 => <[u8; 16]>::try_from(self.ip.as_ref())
                .ok()
                .map(IpAddr::from),
            _ => None,
        }
    }

    pub fn new(addr: SocketAddr, tcp: u16) -> Self {
        let ip = match addr.ip() {
            IpAddr::V4(a) => Bytes::copy_from_slice(&a.octets()),
            IpAddr::V6(a) => Bytes::copy_from_slice(&a.octets()),
        };
        Self {
            ip,
            udp: addr.port(),
            tcp,
        }
    }
}

fn parse_ip(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => <[u8; 4]>::try_from(b)
            .ok()
            .map(|o| IpAddr::V4(Ipv4Addr::from(o))),
        16 => <[u8; 16]>::try_from(b)
            .ok()
            .map(|o| IpAddr::V6(Ipv6Addr::from(o))),
        _ => None,
    }
}

impl Decodable for Endpoint {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let p = &mut open_list(buf)?;
        let e = Endpoint {
            ip: Decodable::decode(p)?,
            udp: Decodable::decode(p)?,
            tcp: Decodable::decode(p)?,
        };
        end_list(p)?;
        Ok(e)
    }
}

/// A node entry of a Neighbors packet: `[ip, udp, tcp, id]`.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable)]
pub struct WireNode {
    pub ip: Bytes,
    pub udp: u16,
    pub tcp: u16,
    pub id: B512,
}

impl Decodable for WireNode {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let p = &mut open_list(buf)?;
        let n = WireNode {
            ip: Decodable::decode(p)?,
            udp: Decodable::decode(p)?,
            tcp: Decodable::decode(p)?,
            id: Decodable::decode(p)?,
        };
        end_list(p)?;
        Ok(n)
    }
}

/// The next RLP item, including its header, advancing `buf` past it.
fn take_raw<'a>(buf: &mut &'a [u8]) -> alloy_rlp::Result<&'a [u8]> {
    let start = *buf;
    let h = alloy_rlp::Header::decode(buf)?;
    let (_, rest) = buf
        .split_at_checked(h.payload_length)
        .ok_or(alloy_rlp::Error::InputTooShort)?;
    *buf = rest;
    let consumed = start.len() - rest.len();
    Ok(&start[..consumed])
}

/// The payload of the next RLP list, advancing `buf` past it.
fn open_list<'a>(buf: &mut &'a [u8]) -> alloy_rlp::Result<&'a [u8]> {
    let h = alloy_rlp::Header::decode(buf)?;
    if !h.list {
        return Err(alloy_rlp::Error::UnexpectedString);
    }
    let (payload, rest) = buf
        .split_at_checked(h.payload_length)
        .ok_or(alloy_rlp::Error::InputTooShort)?;
    *buf = rest;
    Ok(payload)
}

fn end_list(p: &[u8]) -> alloy_rlp::Result<()> {
    if p.is_empty() {
        Ok(())
    } else {
        Err(alloy_rlp::Error::ListLengthMismatch {
            expected: 0,
            got: p.len(),
        })
    }
}

/// The packets we speak. Fields after the documented ones (`ENRSeq`, forward-compatibility
/// tail) are ignored on decode and never sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    /// Sent as type 5 (XDC); type 1 is accepted on input as well (`v4wire.go:245-260`).
    Ping {
        version: u64,
        from: Endpoint,
        to: Endpoint,
        expiration: u64,
    },
    Pong {
        to: Endpoint,
        reply_tok: Bytes,
        expiration: u64,
    },
    FindNode {
        target: B512,
        expiration: u64,
    },
    Neighbors {
        nodes: Vec<WireNode>,
        expiration: u64,
    },
    EnrRequest {
        expiration: u64,
    },
    EnrResponse {
        reply_tok: Bytes,
        record: Bytes,
    },
}

impl Packet {
    /// Index in [`crate::disc_meter::V4_TYPES`].
    fn slot(&self) -> usize {
        match self {
            Packet::Ping { .. } => 0,
            Packet::Pong { .. } => 1,
            Packet::FindNode { .. } => 2,
            Packet::Neighbors { .. } => 3,
            Packet::EnrRequest { .. } => 4,
            Packet::EnrResponse { .. } => 5,
        }
    }

    pub fn kind(&self) -> u8 {
        match self {
            Packet::Ping { .. } => PING_XDC,
            Packet::Pong { .. } => PONG,
            Packet::FindNode { .. } => FINDNODE,
            Packet::Neighbors { .. } => NEIGHBORS,
            Packet::EnrRequest { .. } => ENR_REQUEST,
            Packet::EnrResponse { .. } => ENR_RESPONSE,
        }
    }

    fn body(&self) -> Vec<u8> {
        let mut p = Vec::new();
        match self {
            Packet::Ping {
                version,
                from,
                to,
                expiration,
            } => {
                version.encode(&mut p);
                from.encode(&mut p);
                to.encode(&mut p);
                expiration.encode(&mut p);
            }
            Packet::Pong {
                to,
                reply_tok,
                expiration,
            } => {
                to.encode(&mut p);
                reply_tok.encode(&mut p);
                expiration.encode(&mut p);
            }
            Packet::FindNode { target, expiration } => {
                target.encode(&mut p);
                expiration.encode(&mut p);
            }
            Packet::Neighbors { nodes, expiration } => {
                nodes.encode(&mut p);
                expiration.encode(&mut p);
            }
            Packet::EnrRequest { expiration } => {
                expiration.encode(&mut p);
            }
            Packet::EnrResponse { reply_tok, record } => {
                reply_tok.encode(&mut p);
                // `record` is already the RLP list of the ENR; append it raw.
                p.extend_from_slice(record);
            }
        }
        let mut out = Vec::with_capacity(p.len() + 3);
        alloy_rlp::Header {
            list: true,
            payload_length: p.len(),
        }
        .encode(&mut out);
        out.extend(p);
        out
    }
}

/// `hash(32) ++ signature(65) ++ type ++ rlp(body)`, signed over `keccak(type ++ body)`.
/// Returns the datagram and its hash (the reply token of the pong).
pub fn encode(key: &SecretKey, packet: &Packet) -> (Vec<u8>, B256) {
    encode_typed(key, packet, packet.kind())
}

/// Like [`encode`], but Ping can be type 1 (public discv4) or type 5 (XDC).
fn encode_typed(key: &SecretKey, packet: &Packet, kind: u8) -> (Vec<u8>, B256) {
    let mut typed = vec![kind];
    typed.extend(packet.body());
    let digest = Message::from_digest(keccak256(&typed).0);
    let (rid, sig) = RecoverableSignature::sign_ecdsa_recoverable(digest, key).serialize_compact();
    let mut out = vec![0u8; 32];
    out.extend_from_slice(&sig);
    out.push(u8::from(rid));
    out.extend(typed);
    let hash = keccak256(&out[32..]);
    out[..32].copy_from_slice(hash.as_slice());
    (out, hash)
}

/// Check the hash and the signature, recover the sender, decode the packet. Expiry is the
/// caller's: it needs a clock.
pub fn decode(data: &[u8]) -> Result<(Packet, PeerId, B256), DiscError> {
    decode_typed(data, true)
}

/// `xdc_ping`: type 5 is the XDC ping (default). When false, type 5 is an ENR request.
fn decode_typed(data: &[u8], xdc_ping: bool) -> Result<(Packet, PeerId, B256), DiscError> {
    if data.len() <= HEAD || data.len() > MAX_PACKET {
        return Err(DiscError::Size(data.len()));
    }
    let (hash, rest) = data.split_at(32);
    if keccak256(rest).as_slice() != hash {
        return Err(DiscError::BadHash);
    }
    let (sig, typed) = rest.split_at(65);
    let rid = RecoveryId::try_from(i32::from(sig[64])).map_err(|_| DiscError::BadSignature)?;
    let sig =
        RecoverableSignature::from_compact(&sig[..64], rid).map_err(|_| DiscError::BadSignature)?;
    let msg = Message::from_digest(keccak256(typed).0);
    let key = sig
        .recover_ecdsa(msg)
        .map_err(|_| DiscError::BadSignature)?;
    let from = reth_network_peers::pk2id(&key);
    let mut body = &typed[1..];
    let packet = match typed[0] {
        PING => {
            let p = &mut open_list(&mut body)?;
            Packet::Ping {
                version: Decodable::decode(p)?,
                from: Decodable::decode(p)?,
                to: Decodable::decode(p)?,
                expiration: Decodable::decode(p)?,
            }
        }
        PING_XDC if xdc_ping => {
            let p = &mut open_list(&mut body)?;
            Packet::Ping {
                version: Decodable::decode(p)?,
                from: Decodable::decode(p)?,
                to: Decodable::decode(p)?,
                expiration: Decodable::decode(p)?,
            }
        }
        ENR_REQUEST if !xdc_ping => {
            let p = &mut open_list(&mut body)?;
            Packet::EnrRequest {
                expiration: Decodable::decode(p)?,
            }
        }
        PONG => {
            let p = &mut open_list(&mut body)?;
            Packet::Pong {
                to: Decodable::decode(p)?,
                reply_tok: Decodable::decode(p)?,
                expiration: Decodable::decode(p)?,
            }
        }
        FINDNODE => {
            let p = &mut open_list(&mut body)?;
            Packet::FindNode {
                target: Decodable::decode(p)?,
                expiration: Decodable::decode(p)?,
            }
        }
        NEIGHBORS => {
            let p = &mut open_list(&mut body)?;
            Packet::Neighbors {
                nodes: Decodable::decode(p)?,
                expiration: Decodable::decode(p)?,
            }
        }
        ENR_RESPONSE => {
            let p = &mut open_list(&mut body)?;
            let reply_tok = Decodable::decode(p)?;
            let record = Bytes::copy_from_slice(take_raw(p)?);
            Packet::EnrResponse { reply_tok, record }
        }
        t => return Err(DiscError::UnknownType(t)),
    };
    Ok((packet, from, B256::from_slice(hash)))
}

fn expired(expiration: u64, now_ms: u64) -> bool {
    // geth `v4wire.Expired`: `time.Unix(int64(ts), 0).Before(now)`. Hive PastExpiration
    // sets `Expiration: -futureExpiration()`, which wraps the uint64 so the high bit is
    // set; as i64 that is a time in the past.
    let expiration = i64::from_le_bytes(expiration.to_le_bytes());
    let now = i64::try_from(now_ms / 1000).unwrap_or(i64::MAX);
    expiration < now
}

/// The wall clock in Unix milliseconds; 0 before 1970.
fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The RLP value of the ENR `eth` key: a list holding one fork id (devp2p enr-entries/eth.md).
pub fn enr_eth_value(f: crate::eth::StatusForkId) -> Vec<u8> {
    alloy_rlp::encode(vec![f])
}

/// The first fork id of a raw RLP `eth` ENR value; `None` when it is not a list of fork ids.
pub fn parse_enr_eth(raw: &[u8]) -> Option<crate::eth::StatusForkId> {
    let mut b = raw;
    let list: Vec<crate::eth::StatusForkId> = Decodable::decode(&mut b).ok()?;
    list.first().copied()
}

/// The ENR key of the client entry (EIP-7636).
pub const ENR_CLIENT_KEY: &str = "client";

/// The `ClientName` element of our ENR `client` entry (EIP-7636): concise, no spaces.
pub const ENR_CLIENT_NAME: &str = "xone";

/// The RLP value of our ENR `client` key (EIP-7636): `[ClientName, Version]`, the name and the
/// crate version only. The optional `BuildVersion` element is never sent, so no build or commit id
/// leaves the node.
pub fn enr_client_value() -> Vec<u8> {
    alloy_rlp::encode(vec![
        ENR_CLIENT_NAME.as_bytes(),
        env!("CARGO_PKG_VERSION").as_bytes(),
    ])
}

/// A signed v4 ENR (`[sig, seq, k, v, ...]`) for this node (EIP-778). `client` is the raw RLP
/// value of the EIP-7636 `client` entry, when it is on.
fn encode_local_enr(
    key: &SecretKey,
    seq: u64,
    ip: IpAddr,
    udp: u16,
    tcp: u16,
    eth: Option<crate::eth::StatusForkId>,
    client: Option<&[u8]>,
) -> Vec<u8> {
    let pk = secp256k1::PublicKey::from_secret_key(key);
    let compressed = pk.serialize();
    let mut content = Vec::new();
    seq.encode(&mut content);
    // EIP-7636 `client` entry: "client" sorts before "eth"
    if let Some(v) = client {
        ENR_CLIENT_KEY.as_bytes().encode(&mut content);
        content.extend_from_slice(v);
    }
    // EIP-2124 `eth` entry: `[[hash, next]]`; "eth" sorts before "id"
    if let Some(f) = eth {
        b"eth".as_slice().encode(&mut content);
        content.extend_from_slice(&enr_eth_value(f));
    }
    b"id".as_slice().encode(&mut content);
    b"v4".as_slice().encode(&mut content);
    if let IpAddr::V4(v) = ip {
        if !v.is_unspecified() {
            b"ip".as_slice().encode(&mut content);
            v.octets().encode(&mut content);
        }
    } else if let IpAddr::V6(v) = ip {
        if !v.is_unspecified() {
            b"ip6".as_slice().encode(&mut content);
            v.octets().encode(&mut content);
        }
    }
    b"secp256k1".as_slice().encode(&mut content);
    compressed.as_slice().encode(&mut content);
    if tcp != 0 {
        b"tcp".as_slice().encode(&mut content);
        tcp.encode(&mut content);
    }
    if udp != 0 {
        b"udp".as_slice().encode(&mut content);
        udp.encode(&mut content);
    }
    // keys must be lexicographic: client, eth, id, ip/ip6, secp256k1, tcp, udp — already in that order.
    let mut content_rlp = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: content.len(),
    }
    .encode(&mut content_rlp);
    content_rlp.extend_from_slice(&content);
    let hash = keccak256(&content_rlp);
    let sig = secp256k1::ecdsa::sign(Message::from_digest(hash.0), key).serialize_compact();
    let mut rec = Vec::new();
    sig.as_slice().encode(&mut rec);
    rec.extend_from_slice(&content);
    let mut out = Vec::new();
    alloy_rlp::Header {
        list: true,
        payload_length: rec.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(&rec);
    out
}

/// A discovered node: where to send UDP, and the TCP port of RLPx.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub id: PeerId,
    pub addr: SocketAddr,
    pub tcp: u16,
}

fn log_dist(a: &B256, b: &B256) -> usize {
    let mut lz = 0usize;
    for (x, y) in a.iter().zip(b.iter()) {
        let v = x ^ y;
        if v == 0 {
            lz += 8;
        } else {
            lz += usize::try_from(v.leading_zeros()).unwrap_or(8);
            break;
        }
    }
    256 - lz
}

#[derive(Debug, Clone)]
struct Entry {
    node: Node,
    /// When a pong last proved `node.addr` (Unix ms).
    bond_ms: u64,
    /// Revalidation pings unanswered since that pong.
    fails: u8,
}

/// The diversity group of a public address: its /24 for IPv4, its /48 for IPv6. `None` for a
/// loopback, private, link-local or unique-local address: geth's `DistinctNetSet.Add` admits
/// LAN addresses without counting them, so a private network can bootstrap from one subnet. The
/// exception grants no trust: such a node still needs a pong and is only relayed to LAN hosts.
/// IPv6 uses /48 (an end-site allocation) where geth applies its 24-bit mask to both families.
pub(crate) fn subnet(ip: IpAddr) -> Option<[u8; 7]> {
    let ip = ip.to_canonical();
    if lan(ip) {
        return None;
    }
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            Some([4, o[0], o[1], o[2], 0, 0, 0])
        }
        IpAddr::V6(a) => {
            let o = a.octets();
            Some([6, o[0], o[1], o[2], o[3], o[4], o[5]])
        }
    }
}

/// LAN or loopback (geth `netutil.IsLAN`), for a canonical address (`::ffff:a.b.c.d` as IPv4).
/// [`subnet`] and [`relay_ok`] share it so they cannot disagree.
fn lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            a.is_loopback() || a.is_private() || a.is_link_local() || a.octets()[0] == 0
        }
        IpAddr::V6(a) => {
            let s0 = a.segments()[0];
            a.is_loopback() || (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80
        }
    }
}

/// Nodes by log distance from us: 17 buckets of at most 16, so at most 272 nodes. A node is in
/// the table only after a pong proved its endpoint. A full bucket keeps its members and puts the
/// new node in that bucket's replacement list (at most [`MAX_REPLACEMENTS`], newest kept). A
/// member whose endpoint fails [`MAX_FAILS`] revalidation pings in a row is dropped and the
/// newest replacement that fits the subnet limits takes its place (geth `table.go`
/// `addReplacement`, `table_reval.go`). One public subnet holds at most [`BUCKET_SUBNET_LIMIT`]
/// entries of a bucket and [`TABLE_SUBNET_LIMIT`] of the table; the counts are derived from the
/// entries, so insert, refresh and an endpoint change can never leave them stale.
#[derive(Debug)]
pub struct Table {
    local: B256,
    buckets: [Vec<Entry>; BUCKETS],
    repl: [Vec<Entry>; BUCKETS],
}

impl Table {
    pub fn new(local: &PeerId) -> Self {
        Self {
            local: keccak256(local),
            buckets: Default::default(),
            repl: Default::default(),
        }
    }

    /// The bucket members, nearest bucket first, as `(node, last pong in Unix ms, revalidation
    /// pings unanswered since)`; replacements are not listed (geth `DiscoveryV4Table`).
    pub fn buckets(&self) -> Vec<Vec<(Node, u64, u8)>> {
        self.buckets
            .iter()
            .map(|b| {
                b.iter()
                    .map(|e| (e.node.clone(), e.bond_ms, e.fails))
                    .collect()
            })
            .collect()
    }

    fn bucket(&self, id: &B256) -> Option<usize> {
        match log_dist(&self.local, id) {
            0 => None,
            d => Some(d.saturating_sub(MIN_DISTANCE).min(BUCKETS - 1)),
        }
    }

    /// Adds or refreshes a node whose endpoint a pong proved at `now_ms`. `false`: the node is us,
    /// its subnet already has its share of the bucket or table (a refused endpoint change keeps the
    /// old entry as it is), or its bucket is full (it is then kept as a replacement).
    pub fn insert(&mut self, node: Node, now_ms: u64) -> bool {
        let Some(b) = self.bucket(&keccak256(node.id)) else {
            return false;
        };
        if !self.subnet_ok(b, &node) {
            return false;
        }
        let entry = Entry {
            node,
            bond_ms: now_ms,
            fails: 0,
        };
        let bucket = &mut self.buckets[b];
        if let Some(e) = bucket.iter_mut().find(|e| e.node.id == entry.node.id) {
            *e = entry;
            return true;
        }
        if bucket.len() >= BUCKET_SIZE {
            let r = &mut self.repl[b];
            r.retain(|e| e.node.id != entry.node.id);
            if r.len() >= MAX_REPLACEMENTS {
                r.remove(0);
            }
            r.push(entry);
            return false;
        }
        bucket.push(entry);
        true
    }

    /// Whether `node` fits the subnet limits of bucket `b` and of the table; `node` itself is not
    /// counted, so a refresh does not compete with itself.
    fn subnet_ok(&self, b: usize, node: &Node) -> bool {
        let Some(net) = subnet(node.addr.ip()) else {
            return true;
        };
        let same = |e: &&Entry| e.node.id != node.id && subnet(e.node.addr.ip()) == Some(net);
        self.buckets[b].iter().filter(same).count() < BUCKET_SUBNET_LIMIT
            && self.buckets.iter().flatten().filter(same).count() < TABLE_SUBNET_LIMIT
    }

    /// A member's endpoint did not answer a ping. After [`MAX_FAILS`] in a row it is removed and
    /// the newest replacement of its bucket, if any, takes the place. `true`: it was removed.
    pub fn fail(&mut self, id: &PeerId) -> bool {
        let Some(b) = self.bucket(&keccak256(id)) else {
            return false;
        };
        let bucket = &mut self.buckets[b];
        let Some(i) = bucket.iter().position(|e| e.node.id == *id) else {
            return false;
        };
        let e = &mut bucket[i];
        e.fails = e.fails.saturating_add(1);
        if e.fails < MAX_FAILS {
            return false;
        }
        bucket.remove(i);
        while let Some(r) = self.repl[b].pop() {
            if self.subnet_ok(b, &r.node) {
                self.buckets[b].push(r);
                break;
            }
        }
        true
    }

    /// The member proven longest ago, if that was [`REVALIDATE_MS`] or more before `now_ms`.
    pub fn stalest(&self, now_ms: u64) -> Option<Node> {
        self.buckets
            .iter()
            .flatten()
            .filter(|e| now_ms.saturating_sub(e.bond_ms) >= REVALIDATE_MS)
            .min_by_key(|e| e.bond_ms)
            .map(|e| e.node.clone())
    }

    /// The member, if a pong proved its endpoint within [`BOND_EXPIRATION_MS`] of `now_ms`.
    pub fn bonded(&self, id: &PeerId, now_ms: u64) -> Option<&Node> {
        self.entry(id)
            .filter(|e| now_ms.saturating_sub(e.bond_ms) < BOND_EXPIRATION_MS)
            .map(|e| &e.node)
    }

    fn entry(&self, id: &PeerId) -> Option<&Entry> {
        self.buckets.iter().flatten().find(|e| e.node.id == *id)
    }

    pub fn len(&self) -> usize {
        self.buckets.iter().map(Vec::len).sum()
    }

    /// Replacement candidates held, at most `17 * MAX_REPLACEMENTS`.
    pub fn replacements(&self) -> usize {
        self.repl.iter().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, id: &PeerId) -> Option<&Node> {
        self.entry(id).map(|e| &e.node)
    }

    /// The `n` nodes closest to `target` (a keccak of a node id), nearest first.
    pub fn closest(&self, target: &B256, n: usize) -> Vec<Node> {
        let mut all: Vec<(B256, &Node)> = self
            .buckets
            .iter()
            .flatten()
            .map(|e| &e.node)
            .map(|e| {
                let mut x = keccak256(e.id);
                for (a, b) in x.0.iter_mut().zip(target.iter()) {
                    *a ^= b;
                }
                (x, e)
            })
            .collect();
        all.sort_by_key(|(d, _)| *d);
        all.into_iter().take(n).map(|(_, e)| e.clone()).collect()
    }

    /// `n` nodes of the whole table in an order fixed by `seed` (geth feeds its dial
    /// scheduler random table nodes). The same table and seed give the same nodes; another seed
    /// gives another sample, so every node is eventually offered, not only the nearest to one point.
    pub fn sample(&self, seed: u64, n: usize) -> Vec<Node> {
        let mut all: Vec<&Node> = self.buckets.iter().flatten().map(|e| &e.node).collect();
        // the table's own order depends on arrival: sort by id first so the seed alone decides
        all.sort_by_key(|e| e.id);
        // SplitMix64 drives a Fisher-Yates shuffle of the first `n` places
        let mut state = seed;
        let mut next = move || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let len = all.len();
        for i in 0..n.min(len) {
            let span = u64::try_from(len - i).unwrap_or(u64::MAX);
            let j = i + usize::try_from(next() % span).unwrap_or(0);
            all.swap(i, j);
        }
        all.into_iter().take(n).cloned().collect()
    }
}

/// Where datagrams go. Delivery is best effort, as UDP is.
pub trait Transport {
    fn send(&mut self, to: SocketAddr, data: Vec<u8>);
}

impl Transport for tokio::net::UdpSocket {
    fn send(&mut self, to: SocketAddr, data: Vec<u8>) {
        // A full socket buffer drops the datagram, like the network would.
        let _ = self.try_send_to(&data, to);
    }
}

impl Transport for std::sync::Arc<tokio::net::UdpSocket> {
    fn send(&mut self, to: SocketAddr, data: Vec<u8>) {
        let _ = self.try_send_to(&data, to);
    }
}

/// Test and replay transport: collects `(destination, datagram)`.
impl Transport for Vec<(SocketAddr, Vec<u8>)> {
    fn send(&mut self, to: SocketAddr, data: Vec<u8>) {
        self.push((to, data));
    }
}

struct PendingPing {
    hash: B256,
    addr: SocketAddr,
    tcp: u16,
    sent_ms: u64,
    /// Sent to answer an inbound Ping ([`MAX_BOND_BACK`]).
    bond_back: bool,
}

struct PendingFind {
    addr: SocketAddr,
    sent_ms: u64,
    received: usize,
}

/// geth `netutil.CheckRelayAddr` (`p2p/netutil/net.go:197-222`) for the cases that matter: a
/// relayed address is never unspecified or multicast; loopback and private addresses are only
/// relayed by a host on such a network. Stricter than geth by choice: geth's special4 does not
/// list 100.64.0.0/10, here a shared-space address is only relayed by a sender in that space or
/// on the LAN.
fn relay_ok(sender: IpAddr, addr: IpAddr) -> bool {
    let (sender, addr) = (sender.to_canonical(), addr.to_canonical());
    // special-use IPv4 a node never has (geth `netutil` special4, part): broadcast, 240/4,
    // 192.0.0.0/24, 198.18.0.0/15
    let special = match addr {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_broadcast()
                || o[0] >= 240
                || o[..3] == [192, 0, 0]
                || (o[0] == 198 && o[1] & 0xfe == 18)
        }
        IpAddr::V6(_) => false,
    };
    // shared address space (100.64.0.0/10, carrier NAT) is reachable only from inside it
    // A shared-space sender must not relay LAN or loopback addresses, so the two rules stay apart.
    let cgnat = |ip: IpAddr| matches!(ip, IpAddr::V4(a) if a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64);
    !addr.is_unspecified()
        && !addr.is_multicast()
        && !special
        && (!lan(addr) || lan(sender))
        && (!cgnat(addr) || cgnat(sender) || lan(sender))
}

/// How long a pong's statement of our address counts (geth `p2p/enode` `iptrackWindow`).
pub const IP_WINDOW_MS: u64 = 5 * 60 * 1_000;
/// Distinct reporters that must agree before an address is predicted.
pub const IP_MIN_STATEMENTS: usize = 3;

/// Our external IP as the pongs of other nodes state it (geth `p2p/netutil/iptrack.go`): the
/// latest statement per reporter within [`IP_WINDOW_MS`]; an IP stated by at least
/// [`IP_MIN_STATEMENTS`] distinct reporters, the most stated one, is the prediction. A reporter is
/// the [`subnet`] of the pong's source address, not its node id: a node id costs nothing, so one
/// host with many keys is still one reporter. A LAN or loopback reporter is keyed by its own
/// address and does not count for a public address. A full map drops new reporters (after
/// pruning expired statements) instead of evicting old ones, so a flood cannot push honest
/// statements out.
#[derive(Debug, Default)]
pub struct IpTracker {
    statements: HashMap<Result<[u8; 7], IpAddr>, (IpAddr, u64)>,
}

impl IpTracker {
    /// Bounds the map.
    const MAX: usize = 1_024;

    pub fn add(&mut self, reporter: IpAddr, ip: IpAddr, now_ms: u64) {
        if ip.is_unspecified() || ip.is_multicast() {
            return;
        }
        let key = subnet(reporter).ok_or(reporter);
        // a LAN reporter cannot vouch for a public address (geth keeps them apart)
        if key.is_err() && subnet(ip).is_some() {
            return;
        }
        if self.statements.len() >= Self::MAX && !self.statements.contains_key(&key) {
            self.statements
                .retain(|_, (_, t)| now_ms.saturating_sub(*t) < IP_WINDOW_MS);
            if self.statements.len() >= Self::MAX {
                return;
            }
        }
        self.statements.insert(key, (ip, now_ms));
    }

    pub fn predict(&mut self, now_ms: u64) -> Option<IpAddr> {
        self.statements
            .retain(|_, (_, t)| now_ms.saturating_sub(*t) < IP_WINDOW_MS);
        let mut counts: HashMap<IpAddr, usize> = HashMap::new();
        for (ip, _) in self.statements.values() {
            *counts.entry(*ip).or_default() += 1;
        }
        counts
            .into_iter()
            .filter(|(_, n)| *n >= IP_MIN_STATEMENTS)
            .max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(&a.0)))
            .map(|(ip, _)| ip)
    }
}

pub struct Discv4 {
    key: SecretKey,
    id: PeerId,
    local: SocketAddr,
    tcp_port: u16,
    table: Table,
    /// Pending pings by (id, endpoint): a ping to one id at another IP or port (a Neighbors
    /// entry) neither replaces nor blocks the ping to its real address. A Pong is matched as
    /// geth's reply matchers (`v4_udp.go:485`): same id and IP, and the token picks the ping.
    pings: HashMap<(PeerId, SocketAddr), PendingPing>,
    finds: HashMap<PeerId, PendingFind>,
    restrict: Option<crate::netrestrict::NetRestrict>,
    ips: IpTracker,
    /// Node-id allowlist. `None` is off; when `Some`, unlisted ids get no reply and
    /// are never inserted or pinged.
    allow: Arc<RwLock<Option<HashSet<PeerId>>>>,
    /// When true (default), outgoing pings are type 5 (`UseXDCPing`). When false, they are
    /// the public discv4 type 1, so Hive testers do not read them as ENRREQUEST.
    xdc_ping: bool,
    /// Pings not sent because their quota was full.
    dropped_pings: u64,
    /// Endpoint and time of each verified pong, table member or not: without it a node the
    /// table refuses is never bonded, so each of its pings is answered with a bond-back ping and two
    /// such nodes ping each other in a loop that burns the CPU in signing and recovery.
    bonds: HashMap<PeerId, (SocketAddr, u64)>,
    /// The address our ENR carries (ip, udp, tcp): the advertised one once
    /// [`Discv4::set_advertised`] is called, else the bind address.
    enr_addr: (IpAddr, u16, u16),
    /// The ENR sequence (EIP-778): starts at the Unix time in milliseconds, so a restart signs a
    /// higher one, and rises whenever `enr_addr` changes.
    enr_seq: u64,
    /// Fork id our ENR carries under `eth` (Ethereum rules only).
    enr_eth: Option<crate::eth::StatusForkId>,
    /// Raw RLP value our ENR carries under `client` (EIP-7636); `None` leaves the key out.
    enr_client: Option<Vec<u8>>,
    meter: Arc<crate::disc_meter::DiscMeter>,
}

impl Discv4 {
    /// Talk only to the networks of `r` (`--netrestrict`): packets from other addresses are
    /// dropped, neighbours in them are not pinged, and no ping is sent to them.
    pub fn with_restrict(mut self, r: Option<crate::netrestrict::NetRestrict>) -> Self {
        self.restrict = r;
        self
    }

    /// Share the runtime allowlist with the net service (`perm_*` and SIGHUP update it).
    pub fn with_allowlist(mut self, a: Arc<RwLock<Option<HashSet<PeerId>>>>) -> Self {
        self.allow = a;
        self
    }

    /// Replace the allowlist; `None` turns it off. Used by tests and the net service.
    pub fn set_allowlist(&self, ids: Option<Vec<PeerId>>) {
        *self
            .allow
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            ids.map(|v| v.into_iter().collect());
    }

    fn allowed(&self, ip: IpAddr) -> bool {
        crate::netrestrict::allowed(self.restrict.as_ref(), ip)
    }

    fn node_allowed(&self, id: &PeerId) -> bool {
        self.allow
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_none_or(|a| a.contains(id))
    }

    /// `local` is the UDP address we advertise, `tcp_port` the RLPx port.
    pub fn new(key: SecretKey, local: SocketAddr, tcp_port: u16) -> Self {
        let id = peer_id(&key);
        Self {
            key,
            id,
            local,
            tcp_port,
            table: Table::new(&id),
            pings: HashMap::new(),
            finds: HashMap::new(),
            restrict: None,
            ips: IpTracker::default(),
            allow: Arc::new(RwLock::new(None)),
            xdc_ping: true,
            dropped_pings: 0,
            bonds: HashMap::new(),
            enr_addr: (local.ip(), local.port(), tcp_port),
            enr_seq: unix_ms(),
            enr_eth: None,
            enr_client: None,
            meter: Arc::default(),
        }
    }

    /// Counts packets and table operations in `m` (shared with the metrics endpoint).
    pub fn with_meter(mut self, m: Arc<crate::disc_meter::DiscMeter>) -> Self {
        self.meter = m;
        self
    }

    /// Puts the EIP-2124 fork id in our ENR (`None` removes it); the sequence rises on a change.
    pub fn set_eth_fork(&mut self, f: Option<crate::eth::StatusForkId>) {
        if self.enr_eth != f {
            self.enr_eth = f;
            self.enr_seq = self.enr_seq.saturating_add(1).max(unix_ms());
        }
    }

    /// Puts the EIP-7636 `client` entry ([`enr_client_value`]) in our ENR (`false` removes it); the
    /// sequence rises on a change.
    pub fn set_enr_client(&mut self, on: bool) {
        let v = on.then(enr_client_value);
        if self.enr_client != v {
            self.enr_client = v;
            self.enr_seq = self.enr_seq.saturating_add(1).max(unix_ms());
        }
    }

    /// Send public discv4 type-1 pings (Hive / Ethereum testers).
    pub fn with_standard_ping(mut self) -> Self {
        self.xdc_ping = false;
        self
    }

    pub fn id(&self) -> PeerId {
        self.id
    }

    /// The address peers should use for us (the advertised IP and ports, e.g. after a NAT probe):
    /// the ENR carries it, and its sequence rises when it changes.
    pub fn set_advertised(&mut self, ip: IpAddr, udp: u16, tcp: u16) {
        if self.enr_addr != (ip, udp, tcp) {
            self.enr_addr = (ip, udp, tcp);
            self.enr_seq = self.enr_seq.saturating_add(1).max(unix_ms());
        }
    }

    /// Our signed ENR as an ENRResponse carries it.
    pub fn local_enr(&self) -> Vec<u8> {
        let (ip, udp, tcp) = self.enr_addr;
        encode_local_enr(
            &self.key,
            self.enr_seq,
            ip,
            udp,
            tcp,
            self.enr_eth,
            self.enr_client.as_deref(),
        )
    }

    /// Pings dropped because [`MAX_PENDING`], [`MAX_BOND_BACK`] or
    /// [`MAX_BOND_BACK_PER_SUBNET`] was reached.
    pub fn dropped_pings(&self) -> u64 {
        self.dropped_pings
    }

    pub fn table(&self) -> &Table {
        &self.table
    }

    /// Our external IP as at least [`IP_MIN_STATEMENTS`] bonded nodes see it.
    pub fn external_ip(&mut self, now_ms: u64) -> Option<IpAddr> {
        self.ips.predict(now_ms)
    }

    /// The endpoint a pong proved for `id` within [`BOND_EXPIRATION_MS`]: the table entry, else
    /// the bond record (geth `checkBond`).
    fn proven(&self, id: &PeerId, now_ms: u64) -> Option<SocketAddr> {
        let fresh = |t: u64| now_ms.saturating_sub(t) < BOND_EXPIRATION_MS;
        self.table.bonded(id, now_ms).map(|n| n.addr).or_else(|| {
            self.bonds
                .get(id)
                .filter(|(_, t)| fresh(*t))
                .map(|(a, _)| *a)
        })
    }

    /// Records a verified pong; at [`MAX_BONDS`] the expired and then the oldest bond make room.
    fn bond(&mut self, id: PeerId, addr: SocketAddr, now_ms: u64) {
        if self.bonds.len() >= MAX_BONDS && !self.bonds.contains_key(&id) {
            self.bonds
                .retain(|_, (_, t)| now_ms.saturating_sub(*t) < BOND_EXPIRATION_MS);
            if self.bonds.len() >= MAX_BONDS {
                let oldest = self
                    .bonds
                    .iter()
                    .min_by_key(|(_, (_, t))| *t)
                    .map(|(k, _)| *k);
                if let Some(k) = oldest {
                    self.bonds.remove(&k);
                }
            }
        }
        self.bonds.insert(id, (addr, now_ms));
    }

    fn expiration(now_ms: u64) -> u64 {
        now_ms / 1000 + EXPIRATION_S
    }

    /// Send a ping (type 5) to bond with a node. Does nothing when [`MAX_PENDING`] pings wait.
    pub fn ping(&mut self, now_ms: u64, to: SocketAddr, to_id: PeerId, t: &mut impl Transport) {
        self.ping_with_tcp(now_ms, to, to_id, to.port(), false, t);
    }

    /// Whether a new ping fits its quota: every ping within [`MAX_PENDING`], a bond-back one
    /// also within [`MAX_BOND_BACK`] and [`MAX_BOND_BACK_PER_SUBNET`]. A ping to an (id, endpoint)
    /// already waiting replaces that entry and always fits.
    fn ping_fits(&self, to: SocketAddr, to_id: &PeerId, bond_back: bool) -> bool {
        if self.pings.contains_key(&(*to_id, to)) {
            return true;
        }
        if self.pings.len() >= MAX_PENDING {
            return false;
        }
        if !bond_back {
            return true;
        }
        let backs = self.pings.values().filter(|p| p.bond_back);
        if backs.clone().count() >= MAX_BOND_BACK {
            return false;
        }
        subnet(to.ip()).is_none_or(|net| {
            backs.filter(|p| subnet(p.addr.ip()) == Some(net)).count() < MAX_BOND_BACK_PER_SUBNET
        })
    }

    fn ping_with_tcp(
        &mut self,
        now_ms: u64,
        to: SocketAddr,
        to_id: PeerId,
        tcp: u16,
        bond_back: bool,
        t: &mut impl Transport,
    ) {
        if !self.allowed(to.ip()) {
            return;
        }
        if !self.node_allowed(&to_id) {
            return;
        }
        if !self.ping_fits(to, &to_id, bond_back) {
            self.dropped_pings = self.dropped_pings.saturating_add(1);
            return;
        }
        // a ping of our own to an id we are bonding back with makes the entry ours
        let bond_back = bond_back && self.pings.get(&(to_id, to)).is_none_or(|p| p.bond_back);
        let kind = if self.xdc_ping { PING_XDC } else { PING };
        let (data, hash) = encode_typed(
            &self.key,
            &Packet::Ping {
                version: 4,
                from: Endpoint::new(self.local, self.tcp_port),
                to: Endpoint::new(to, 0),
                expiration: Self::expiration(now_ms),
            },
            kind,
        );
        self.pings.insert(
            (to_id, to),
            PendingPing {
                hash,
                addr: to,
                tcp,
                sent_ms: now_ms,
                bond_back,
            },
        );
        self.meter.v4(crate::disc_meter::OUT, 0);
        t.send(to, data);
    }

    /// Ask a bonded node for the nodes closest to `target`.
    pub fn find_node(&mut self, now_ms: u64, to: &Node, target: PeerId, t: &mut impl Transport) {
        if self.finds.len() >= MAX_PENDING && !self.finds.contains_key(&to.id) {
            return;
        }
        let (data, _) = encode(
            &self.key,
            &Packet::FindNode {
                target,
                expiration: Self::expiration(now_ms),
            },
        );
        self.finds.insert(
            to.id,
            PendingFind {
                addr: to.addr,
                sent_ms: now_ms,
                received: 0,
            },
        );
        self.meter.v4(crate::disc_meter::OUT, 2);
        t.send(to.addr, data);
    }

    /// Forget requests older than [`RESP_TIMEOUT_MS`]. An unanswered ping to a table member's
    /// recorded endpoint counts as a failure of that member ([`Table::fail`]).
    pub fn expire(&mut self, now_ms: u64) {
        let table = &mut self.table;
        self.pings.retain(|(id, _), p| {
            let live = now_ms.saturating_sub(p.sent_ms) < RESP_TIMEOUT_MS;
            if !live && table.get(id).is_some_and(|n| n.addr == p.addr) {
                table.fail(id);
            }
            live
        });
        self.finds
            .retain(|_, f| now_ms.saturating_sub(f.sent_ms) < RESP_TIMEOUT_MS);
    }

    /// Probe the member proven longest ago, when it is due ([`REVALIDATE_MS`]). Call it on a
    /// timer after [`Self::expire`]: one ping per call bounds the refresh traffic, and a member
    /// that stays silent is replaced after [`MAX_FAILS`] calls.
    pub fn revalidate(&mut self, now_ms: u64, t: &mut impl Transport) {
        let t0 = std::time::Instant::now();
        if let Some(n) = self.table.stalest(now_ms) {
            if !self.pings.contains_key(&(n.id, n.addr)) {
                self.ping_with_tcp(now_ms, n.addr, n.id, n.tcp, false, t);
            }
        }
        self.meter.op(2, t0.elapsed());
    }

    /// Process one datagram. An `Err` is a dropped packet; nothing is sent for it.
    pub fn handle(
        &mut self,
        now_ms: u64,
        from: SocketAddr,
        data: &[u8],
        t: &mut impl Transport,
    ) -> Result<(), DiscError> {
        if !self.allowed(from.ip()) {
            return Err(DiscError::Restricted);
        }
        let (packet, id, hash) = decode_typed(data, self.xdc_ping)?;
        if id == self.id {
            return Err(DiscError::SelfPacket);
        }
        if !self.node_allowed(&id) {
            return Err(DiscError::NotAllowed);
        }
        self.meter.v4(crate::disc_meter::IN, packet.slot());
        match packet {
            Packet::Ping {
                from: ep,
                expiration,
                ..
            } => {
                if expired(expiration, now_ms) {
                    return Err(DiscError::Expired);
                }
                let (pong, _) = encode(
                    &self.key,
                    &Packet::Pong {
                        to: Endpoint::new(from, ep.tcp),
                        reply_tok: Bytes::copy_from_slice(hash.as_slice()),
                        expiration: Self::expiration(now_ms),
                    },
                );
                self.meter.v4(crate::disc_meter::OUT, 1);
                t.send(from, pong);
                // Bond back unless a current bond proves this endpoint (`v4_udp.go:704-711`) or a
                // ping to it is already waiting: a replayed Ping must not reflect two packets.
                if self.proven(&id, now_ms) != Some(from) && !self.pings.contains_key(&(id, from)) {
                    self.ping_with_tcp(now_ms, from, id, ep.tcp, true, t);
                }
                Ok(())
            }
            Packet::Pong {
                to,
                reply_tok,
                expiration,
            } => {
                if expired(expiration, now_ms) {
                    return Err(DiscError::Expired);
                }
                let key = self
                    .pings
                    .iter()
                    .find(|((pid, to), p)| {
                        *pid == id
                            && to.ip() == from.ip()
                            && reply_tok.as_ref() == p.hash.as_slice()
                    })
                    .map(|(k, _)| *k)
                    .ok_or(DiscError::Unsolicited)?;
                let p = self.pings.remove(&key).ok_or(DiscError::Unsolicited)?;
                let node = Node {
                    id,
                    addr: p.addr,
                    tcp: p.tcp,
                };
                self.bond(id, node.addr, now_ms);
                let t0 = std::time::Instant::now();
                self.table.insert(node, now_ms);
                self.meter.op(1, t0.elapsed());
                // a verified pong: its `to` is our address as this node sees it
                if let Some(ip) = to.ip_addr() {
                    if relay_ok(from.ip(), ip) {
                        self.ips.add(from.ip(), ip, now_ms);
                    }
                }
                Ok(())
            }
            Packet::FindNode { target, expiration } => {
                if expired(expiration, now_ms) {
                    return Err(DiscError::Expired);
                }
                // No endpoint proof, no answer: a findnode from a spoofed address must not make
                // us send a larger packet to the victim (`v4_udp.go:735-752`). An expired bond
                // must be renewed by a ping/pong first.
                if self.proven(&id, now_ms).is_none_or(|a| a.ip() != from.ip()) {
                    return Err(DiscError::UnknownNode);
                }
                let t0 = std::time::Instant::now();
                let near = self.table.closest(&keccak256(target), BUCKET_SIZE);
                self.meter.op(0, t0.elapsed());
                let nodes: Vec<WireNode> = near
                    .into_iter()
                    .filter(|n| self.node_allowed(&n.id) && relay_ok(from.ip(), n.addr.ip()))
                    .map(|n| {
                        let e = Endpoint::new(n.addr, n.tcp);
                        WireNode {
                            ip: e.ip,
                            udp: e.udp,
                            tcp: e.tcp,
                            id: n.id,
                        }
                    })
                    .collect();
                let exp = Self::expiration(now_ms);
                let mut chunks: Vec<&[WireNode]> = nodes.chunks(MAX_NEIGHBORS).collect();
                if chunks.is_empty() {
                    chunks.push(&[]);
                }
                for c in chunks {
                    let (p, _) = encode(
                        &self.key,
                        &Packet::Neighbors {
                            nodes: c.to_vec(),
                            expiration: exp,
                        },
                    );
                    self.meter.v4(crate::disc_meter::OUT, 3);
                    t.send(from, p);
                }
                Ok(())
            }
            Packet::EnrRequest { expiration } => {
                if expired(expiration, now_ms) {
                    return Err(DiscError::Expired);
                }
                if self.proven(&id, now_ms).is_none_or(|a| a.ip() != from.ip()) {
                    return Err(DiscError::UnknownNode);
                }
                let record = Bytes::from(self.local_enr());
                let (p, _) = encode(
                    &self.key,
                    &Packet::EnrResponse {
                        reply_tok: Bytes::copy_from_slice(hash.as_slice()),
                        record,
                    },
                );
                self.meter.v4(crate::disc_meter::OUT, 5);
                t.send(from, p);
                Ok(())
            }
            Packet::EnrResponse { .. } => Err(DiscError::Unsolicited),
            Packet::Neighbors { nodes, expiration } => {
                if expired(expiration, now_ms) {
                    return Err(DiscError::Expired);
                }
                let f = self.finds.get_mut(&id).ok_or(DiscError::Unsolicited)?;
                if f.addr.ip() != from.ip() {
                    return Err(DiscError::Unsolicited);
                }
                f.received += nodes.len();
                if f.received >= BUCKET_SIZE {
                    self.finds.remove(&id);
                }
                for n in nodes.into_iter().take(BUCKET_SIZE) {
                    let Some(ip) = parse_ip(&n.ip) else { continue };
                    // geth: UDP port above 1024, relayable address, a real key (`v4_udp.go:610-625`)
                    if n.udp <= 1024
                        || n.id == self.id
                        || !self.allowed(ip)
                        || !self.node_allowed(&n.id)
                        || !relay_ok(from.ip(), ip)
                        || self.table.get(&n.id).is_some()
                    {
                        continue;
                    }
                    self.ping_with_tcp(now_ms, SocketAddr::new(ip, n.udp), n.id, n.tcp, false, t);
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const NOW: u64 = 1_700_000_000_000;

    fn key(i: u8) -> SecretKey {
        SecretKey::from_secret_bytes([i; 32]).unwrap()
    }

    fn addr(i: u8) -> SocketAddr {
        SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, i)),
            30_000 + u16::from(i),
        )
    }

    /// Nodes `1..=n` on a fake network. `step` delivers one datagram.
    struct Net {
        nodes: HashMap<SocketAddr, Discv4>,
        queue: VecDeque<(SocketAddr, SocketAddr, Vec<u8>)>, // from, to, data
        log: Vec<(SocketAddr, SocketAddr, u8)>,             // from, to, packet type
        errors: Vec<(SocketAddr, DiscError)>,
    }

    impl Net {
        fn new(n: u8) -> Self {
            let nodes = (1..=n)
                .map(|i| (addr(i), Discv4::new(key(i), addr(i), 40_000 + u16::from(i))))
                .collect();
            Net {
                nodes,
                queue: VecDeque::new(),
                log: Vec::new(),
                errors: Vec::new(),
            }
        }

        fn id(&self, i: u8) -> PeerId {
            self.nodes[&addr(i)].id()
        }

        fn flush(&mut self, from: SocketAddr, out: Vec<(SocketAddr, Vec<u8>)>) {
            for (to, data) in out {
                self.log.push((from, to, data[HEAD]));
                self.queue.push_back((from, to, data));
            }
        }

        fn ping(&mut self, a: u8, b: u8) {
            let id = self.id(b);
            let mut out = Vec::new();
            self.nodes
                .get_mut(&addr(a))
                .unwrap()
                .ping(NOW, addr(b), id, &mut out);
            self.flush(addr(a), out);
        }

        fn find(&mut self, a: u8, b: u8, target: PeerId) {
            let node = self.nodes[&addr(a)]
                .table()
                .get(&self.id(b))
                .unwrap()
                .clone();
            let mut out = Vec::new();
            self.nodes
                .get_mut(&addr(a))
                .unwrap()
                .find_node(NOW, &node, target, &mut out);
            self.flush(addr(a), out);
        }

        fn run(&mut self) {
            while let Some((from, to, data)) = self.queue.pop_front() {
                let mut out = Vec::new();
                if let Err(e) = self
                    .nodes
                    .get_mut(&to)
                    .unwrap()
                    .handle(NOW, from, &data, &mut out)
                {
                    self.errors.push((to, e));
                }
                self.flush(to, out);
            }
        }
    }

    #[test]
    fn ping_is_type_5_and_bonding_fills_both_tables() {
        let mut net = Net::new(2);
        net.ping(1, 2);
        net.run();
        // ping(5), pong(2), ping back(5), pong(2): no packet of type 1, 6 or 7 is ever sent
        let kinds: Vec<u8> = net.log.iter().map(|l| l.2).collect();
        assert_eq!(kinds, [PING_XDC, PONG, PING_XDC, PONG]);
        assert!(net.errors.is_empty(), "{:?}", net.errors);
        let (id1, id2) = (net.id(1), net.id(2));
        let n2 = net.nodes[&addr(1)].table().get(&id2).unwrap();
        assert_eq!((n2.addr, n2.tcp), (addr(2), addr(2).port())); // dialer: tcp defaults to udp port
        let n1 = net.nodes[&addr(2)].table().get(&id1).unwrap();
        assert_eq!((n1.addr, n1.tcp), (addr(1), 40_001)); // listener learns the tcp port of the ping
    }

    /// two nodes whose tables refuse each other (one public /24 already at its share) bond
    /// once; before the bond record they pinged each other back for ever.
    #[test]
    fn nodes_the_table_refuses_still_bond_once() {
        let pubaddr = |i: u8| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, i)), 30_303);
        let mut d: Vec<Discv4> = (1..=2)
            .map(|i| Discv4::new(key(i), pubaddr(i), 30_303))
            .collect();
        for x in &mut d {
            for i in 10..=250 {
                let node = Node {
                    id: peer_id(&key(i)),
                    addr: pubaddr(i),
                    tcp: 30_303,
                };
                x.table.insert(node, NOW);
            }
        }
        let mut queue = std::collections::VecDeque::new();
        let mut out = Vec::new();
        let id0 = d[0].id();
        d[1].ping(NOW, pubaddr(1), id0, &mut out);
        queue.extend(out.drain(..).map(|(to, p)| (1usize, to, p)));
        let mut sent = 0;
        while let Some((from, _to, p)) = queue.pop_front() {
            sent += 1;
            assert!(sent <= 8, "ping loop");
            let to = 1 - from;
            d[to]
                .handle(NOW, [pubaddr(1), pubaddr(2)][from], &p, &mut out)
                .unwrap();
            queue.extend(out.drain(..).map(|(t, p)| (to, t, p)));
        }
        assert_eq!(sent, 4);
        assert!(d[0].table().get(&d[1].id()).is_none());
        assert_eq!(d[0].proven(&d[1].id(), NOW), Some(pubaddr(2)));
    }

    #[test]
    fn findnode_needs_a_bond_and_returns_neighbors_that_get_pinged() {
        let mut net = Net::new(4);
        // 1 bonds with 2, 3 bonds with 2; 4 never bonds
        net.ping(1, 2);
        net.ping(3, 2);
        net.run();
        net.log.clear();
        // 4 asks 2 without a bond: dropped, nothing sent back
        let id2 = net.id(2);
        let mut out = Vec::new();
        let (data, _) = encode(
            &key(4),
            &Packet::FindNode {
                target: net.id(1),
                expiration: NOW / 1000 + 20,
            },
        );
        net.nodes
            .get_mut(&addr(2))
            .unwrap()
            .handle(NOW, addr(4), &data, &mut out)
            .unwrap_err();
        assert!(out.is_empty());
        // 1 asks 2: neighbors carry 1 and 3 (2 knows both), 1 pings 3 and bonds
        let t = net.id(3);
        net.find(1, 2, t);
        net.run();
        let kinds: Vec<u8> = net.log.iter().map(|l| l.2).collect();
        assert_eq!(&kinds[..2], &[FINDNODE, NEIGHBORS]);
        assert!(net.nodes[&addr(1)].table().get(&net.id(3)).is_some());
        assert!(net.nodes[&addr(3)].table().get(&net.id(1)).is_some());
        let _ = id2;
    }

    #[test]
    fn meter_counts_each_packet_type_by_direction() {
        use crate::disc_meter::{IN, OUT};
        let mut net = Net::new(2);
        net.ping(1, 2);
        net.run();
        let t = net.id(2);
        net.find(1, 2, t);
        net.run();
        let (a, b) = (
            net.nodes[&addr(1)].meter.snapshot(),
            net.nodes[&addr(2)].meter.snapshot(),
        );
        // [ping, pong, findnode, neighbors, enrrequest, enrresponse]; 1 asks, 2 answers, and 2
        // bonds back with a ping of its own that 1 answers
        assert_eq!(
            (a.v4[OUT], a.v4[IN]),
            ([1, 1, 1, 0, 0, 0], [1, 1, 0, 1, 0, 0])
        );
        assert_eq!(
            (b.v4[OUT], b.v4[IN]),
            ([1, 1, 0, 1, 0, 0], [1, 1, 1, 0, 0, 0])
        );
        assert!(a.ops[1].1 >= 1, "the pong inserted node 2: {:?}", a.ops);
        assert_eq!(b.ops[0].1, 1, "one lookup answered the findnode");
    }

    #[test]
    fn bad_packets_are_dropped_without_a_reply() {
        let mut net = Net::new(2);
        let (good, _) = encode(
            &key(1),
            &Packet::Ping {
                version: 4,
                from: Endpoint::new(addr(1), 1),
                to: Endpoint::new(addr(2), 0),
                expiration: NOW / 1000 + 20,
            },
        );
        let mut out: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        let b = net.nodes.get_mut(&addr(2)).unwrap();
        // flipped payload byte: bad hash; flipped hash byte: bad hash; truncated and oversized
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(
            b.handle(NOW, addr(1), &bad, &mut out),
            Err(DiscError::BadHash)
        );
        assert_eq!(
            b.handle(NOW, addr(1), &good[..40], &mut out),
            Err(DiscError::Size(40))
        );
        assert_eq!(
            b.handle(NOW, addr(1), &vec![0; 1281], &mut out),
            Err(DiscError::Size(1281))
        );
        // expired a second ago
        assert_eq!(
            b.handle(NOW + 21_000, addr(1), &good, &mut out),
            Err(DiscError::Expired)
        );
        // our own packet
        let mut own = Vec::new();
        let a = net.nodes.get_mut(&addr(1)).unwrap();
        assert_eq!(
            a.handle(NOW, addr(1), &good, &mut own),
            Err(DiscError::SelfPacket)
        );
        assert!(out.is_empty() && own.is_empty());
        // a pong nobody asked for, a neighbors nobody asked for
        let b = net.nodes.get_mut(&addr(2)).unwrap();
        let (pong, _) = encode(
            &key(1),
            &Packet::Pong {
                to: Endpoint::new(addr(2), 0),
                reply_tok: Bytes::from(vec![0; 32]),
                expiration: NOW / 1000 + 20,
            },
        );
        assert_eq!(
            b.handle(NOW, addr(1), &pong, &mut out),
            Err(DiscError::Unsolicited)
        );
        let (nb, _) = encode(
            &key(1),
            &Packet::Neighbors {
                nodes: vec![],
                expiration: NOW / 1000 + 20,
            },
        );
        assert_eq!(
            b.handle(NOW, addr(1), &nb, &mut out),
            Err(DiscError::Unsolicited)
        );
        assert!(b.table().is_empty());
    }

    /// A packet with a signature that recovers some other key, and the ENR packet types, are never
    /// answered; type 1 (a standard ping) is accepted and answered with a pong.
    #[test]
    fn enr_types_ignored_and_standard_ping_accepted() {
        let mut net = Net::new(2);
        let (mut p, _) = encode(
            &key(1),
            &Packet::Ping {
                version: 4,
                from: Endpoint::new(addr(1), 1),
                to: Endpoint::new(addr(2), 0),
                expiration: NOW / 1000 + 20,
            },
        );
        // retype to 1: re-sign by hand is not needed, the hash and signature cover the type byte, so
        // build the datagram with the type changed and re-signed through `encode`'s own steps
        let resign = |p: &mut Vec<u8>, t: u8| {
            p[HEAD] = t;
            let digest = Message::from_digest(keccak256(&p[97..]).0);
            let (rid, sig) =
                RecoverableSignature::sign_ecdsa_recoverable(digest, &key(1)).serialize_compact();
            p[32..96].copy_from_slice(&sig);
            p[96] = u8::from(rid);
            let h = keccak256(&p[32..]);
            p[..32].copy_from_slice(h.as_slice());
        };
        let b = net.nodes.get_mut(&addr(2)).unwrap();
        let mut out: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        resign(&mut p, PING);
        b.handle(NOW, addr(1), &p, &mut out).unwrap();
        assert_eq!(out[0].1[HEAD], PONG);
        out.clear();
        resign(&mut p, ENR_RESPONSE);
        // a ping body under type 6 does not decode as ENRRESPONSE; nothing is sent
        assert!(b.handle(NOW, addr(1), &p, &mut out).is_err());
        assert!(out.is_empty());
        for t in [0, 7, 9] {
            resign(&mut p, t);
            assert_eq!(
                b.handle(NOW, addr(1), &p, &mut out),
                Err(DiscError::UnknownType(t))
            );
        }
        assert!(out.is_empty());
    }

    #[test]
    fn a_wrapped_unix_expiration_is_in_the_past() {
        // Hive `Expiration: -futureExpiration()` is a uint64 with the high bit set.
        let wrapped = 0u64.wrapping_sub(NOW / 1000 + 20);
        assert!(expired(wrapped, NOW));
        assert!(expired(NOW / 1000 - 1, NOW));
        assert!(!expired(NOW / 1000 + 20, NOW));
    }

    #[test]
    fn standard_mode_answers_enr_request_after_a_bond() {
        let mut net = Net::new(2);
        {
            let n = net.nodes.get_mut(&addr(2)).unwrap();
            *n = Discv4::new(key(2), addr(2), 40_002).with_standard_ping();
        }
        let mut out = Vec::new();
        let (ping, _) = encode_typed(
            &key(1),
            &Packet::Ping {
                version: 4,
                from: Endpoint::new(addr(1), 40_001),
                to: Endpoint::new(addr(2), 0),
                expiration: NOW / 1000 + 20,
            },
            PING,
        );
        net.nodes
            .get_mut(&addr(2))
            .unwrap()
            .handle(NOW, addr(1), &ping, &mut out)
            .unwrap();
        assert!(out.iter().any(|(_, d)| d[HEAD] == PONG));
        let ping_back = out
            .iter()
            .find(|(_, d)| d[HEAD] == PING)
            .map(|(_, d)| d.clone())
            .expect("standard node pings back");
        out.clear();
        let (_, _, hash) = decode(&ping_back).unwrap();
        let (pong, _) = encode(
            &key(1),
            &Packet::Pong {
                to: Endpoint::new(addr(2), 0),
                reply_tok: Bytes::copy_from_slice(hash.as_slice()),
                expiration: NOW / 1000 + 20,
            },
        );
        net.nodes
            .get_mut(&addr(2))
            .unwrap()
            .handle(NOW, addr(1), &pong, &mut out)
            .unwrap();
        out.clear();

        let (req, req_hash) = encode(
            &key(1),
            &Packet::EnrRequest {
                expiration: NOW / 1000 + 20,
            },
        );
        assert_eq!(req[HEAD], ENR_REQUEST);
        net.nodes
            .get_mut(&addr(2))
            .unwrap()
            .handle(NOW, addr(1), &req, &mut out)
            .unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].1[HEAD], ENR_RESPONSE);
        let (pkt, _, _) = decode_typed(&out[0].1, false).unwrap();
        match pkt {
            Packet::EnrResponse { reply_tok, record } => {
                assert_eq!(reply_tok.as_ref(), req_hash.as_slice());
                assert!(!record.is_empty());
            }
            other => panic!("expected ENR response, got {other:?}"),
        }

        // an expired (wrapped) ping is dropped
        let (dead, _) = encode_typed(
            &key(1),
            &Packet::Ping {
                version: 4,
                from: Endpoint::new(addr(1), 40_001),
                to: Endpoint::new(addr(2), 0),
                expiration: 0u64.wrapping_sub(NOW / 1000 + 20),
            },
            PING,
        );
        out.clear();
        assert_eq!(
            net.nodes
                .get_mut(&addr(2))
                .unwrap()
                .handle(NOW, addr(1), &dead, &mut out),
            Err(DiscError::Expired)
        );
        assert!(out.is_empty());
    }

    #[test]
    fn table_is_bounded_and_ping_queue_is_bounded() {
        let me = peer_id(&key(1));
        let mut t = Table::new(&me);
        let mut accepted = 0;
        for i in 0..2000u32 {
            let mut id = [0u8; 64];
            id[..4].copy_from_slice(&i.to_be_bytes());
            id[63] = 1;
            let n = Node {
                id: B512::from(id),
                addr: addr(9),
                tcp: 1,
            };
            accepted += usize::from(t.insert(n, NOW));
        }
        assert!(t.len() <= BUCKETS * BUCKET_SIZE, "{}", t.len());
        assert_eq!(t.len(), accepted);
        assert_eq!(t.closest(&B256::ZERO, 5).len(), 5);
        // a seeded sample is reproducible, differs by seed, and reaches nodes outside the
        // 16 nearest to the zero hash
        let ids = |v: Vec<Node>| v.into_iter().map(|n| n.id).collect::<Vec<_>>();
        assert_eq!(ids(t.sample(7, 16)), ids(t.sample(7, 16)));
        assert_ne!(ids(t.sample(7, 16)), ids(t.sample(8, 16)));
        let near = ids(t.closest(&B256::ZERO, 16));
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..200 {
            seen.extend(ids(t.sample(seed, 16)));
        }
        assert!(seen.iter().any(|i| !near.contains(i)));
        assert!(seen.len() > 100, "{}", seen.len());
        assert_eq!(t.sample(1, usize::MAX).len(), t.len());
        assert!(!t.insert(
            Node {
                id: me,
                addr: addr(1),
                tcp: 1
            },
            NOW
        ));
        assert!(t.replacements() <= BUCKETS * MAX_REPLACEMENTS);
        // more pings than MAX_PENDING are not sent
        let mut d = Discv4::new(key(1), addr(1), 1);
        let mut out = Vec::new();
        for i in 0..(u32::try_from(MAX_PENDING).unwrap() + 50) {
            let mut id = [0u8; 64];
            id[..4].copy_from_slice(&i.to_be_bytes());
            d.ping(NOW, addr(2), B512::from(id), &mut out);
        }
        assert_eq!(out.len(), MAX_PENDING);
        d.expire(NOW + RESP_TIMEOUT_MS);
        d.ping(
            NOW + RESP_TIMEOUT_MS,
            addr(2),
            B512::repeat_byte(7),
            &mut out,
        );
        assert_eq!(out.len(), MAX_PENDING + 1);
    }

    #[test]
    fn relay_rules() {
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let lan = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let wan = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        assert!(relay_ok(lo, lo) && relay_ok(lan, lan) && relay_ok(wan, wan));
        assert!(!relay_ok(wan, lo) && !relay_ok(wan, lan));
        assert!(!relay_ok(wan, IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        assert!(!relay_ok(wan, IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))));
        // mapped, link-local and special-use addresses are not public
        for bad in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "::ffff:169.254.169.254",
            "fe80::1",
            "0.1.2.3",
            "255.255.255.255",
            "198.18.0.1",
            "192.0.0.8",
            "240.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(!relay_ok(wan, ip), "{bad}");
            // a LAN address has no subnet (exempt from diversity limits) and is never relayed
            if super::lan(ip.to_canonical()) {
                assert_eq!(subnet(ip), None, "{bad}");
            }
        }
        let cgnat: IpAddr = "100.64.1.2".parse().unwrap();
        assert!(relay_ok(cgnat, "100.100.0.1".parse().unwrap()));
        assert!(relay_ok(lan, cgnat));
        assert!(!relay_ok(cgnat, lo) && !relay_ok(cgnat, lan));
        assert!(relay_ok(wan, "100.128.0.1".parse().unwrap()));
        let mapped_wan: IpAddr = "::ffff:8.8.8.8".parse().unwrap();
        assert!(relay_ok(wan, mapped_wan));
        assert_eq!(subnet(mapped_wan), subnet(wan));
        assert_eq!(subnet("fe80::1".parse().unwrap()), None);
        assert!(relay_ok(
            "fe80::2".parse().unwrap(),
            "fe80::1".parse().unwrap()
        ));
    }

    /// IP classes from the RFC 6890 / RFC 4193 / RFC 4291 tables, written apart from `lan` and `relay_ok`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Class {
        Unspecified,
        Multicast,
        /// broadcast, 240/4, 192.0.0.0/24, 198.18.0.0/15: no node has one
        Special,
        /// loopback, private, link-local, 0/8, unique-local
        Lan,
        /// 100.64.0.0/10
        Shared,
        Public,
    }

    const V4: [(u32, u8, Class); 14] = [
        (0x0000_0000, 32, Class::Unspecified),
        (0xffff_ffff, 32, Class::Special),
        (0x0000_0000, 8, Class::Lan),
        (0x0a00_0000, 8, Class::Lan),
        (0x7f00_0000, 8, Class::Lan),
        (0xa9fe_0000, 16, Class::Lan),
        (0xac10_0000, 12, Class::Lan),
        (0xc0a8_0000, 16, Class::Lan),
        (0x6440_0000, 10, Class::Shared),
        (0xc000_0000, 24, Class::Special),
        (0xc612_0000, 15, Class::Special),
        (0xe000_0000, 4, Class::Multicast),
        (0xf000_0000, 4, Class::Special),
        (0x0808_0800, 24, Class::Public),
    ];

    const V6: [(u128, u8, Class); 6] = [
        (0, 128, Class::Unspecified),
        (1, 128, Class::Lan),
        (0xfc00 << 112, 7, Class::Lan),
        (0xfe80 << 112, 10, Class::Lan),
        (0xff00 << 112, 8, Class::Multicast),
        (0x2001_0db8 << 96, 32, Class::Public),
    ];

    fn in_net<T: Into<u128> + Copy>(ip: T, net: T, bits: u8, width: u8) -> bool {
        let (ip, net) = (ip.into(), net.into());
        bits == 0 || (ip ^ net) >> (width - bits) == 0
    }

    /// The first matching row wins, so the table lists the narrow rows first.
    fn class(ip: IpAddr) -> Class {
        match ip.to_canonical() {
            IpAddr::V4(a) => V4
                .iter()
                .find(|(net, bits, _)| in_net(u32::from(a), *net, *bits, 32))
                .map_or(Class::Public, |r| r.2),
            IpAddr::V6(a) => V6
                .iter()
                .find(|(net, bits, _)| in_net(u128::from(a), *net, *bits, 128))
                .map_or(Class::Public, |r| r.2),
        }
    }

    /// geth `CheckRelayAddr` plus the shared-space rule, stated over classes.
    fn relay_expected(sender: Class, addr: Class) -> bool {
        match addr {
            Class::Unspecified | Class::Multicast | Class::Special => false,
            Class::Lan => sender == Class::Lan,
            Class::Shared => matches!(sender, Class::Lan | Class::Shared),
            Class::Public => true,
        }
    }

    /// An address in, at the edge of, or just outside a table row, or any address.
    fn address() -> impl proptest::strategy::Strategy<Value = IpAddr> {
        use proptest::prelude::*;
        let v4 = (0..V4.len(), any::<u32>(), 0u8..4).prop_map(|(i, r, edge)| {
            let (net, bits, _) = V4[i];
            let host = u32::MAX.checked_shr(u32::from(bits)).unwrap_or(0);
            let a = match edge {
                0 => net,
                1 => net | host,
                2 => (net | host).wrapping_add(1),
                _ => net | (r & host),
            };
            IpAddr::V4(a.into())
        });
        let v6 = (0..V6.len(), any::<u128>(), 0u8..4).prop_map(|(i, r, edge)| {
            let (net, bits, _) = V6[i];
            let host = u128::MAX.checked_shr(u32::from(bits)).unwrap_or(0);
            let a = match edge {
                0 => net,
                1 => net | host,
                2 => (net | host).wrapping_add(1),
                _ => net | (r & host),
            };
            IpAddr::V6(a.into())
        });
        prop_oneof![
            3 => v4,
            2 => v6,
            1 => any::<u32>().prop_map(|a| IpAddr::V4(a.into())),
            1 => any::<u128>().prop_map(|a| IpAddr::V6(a.into())),
        ]
    }

    fn mapped(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V4(a) => IpAddr::V6(a.to_ipv6_mapped()),
            v6 => v6,
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4_000))]

        /// P7: relay, the diversity subnet and `--netrestrict` agree with the class table on every IP
        /// class, and an IPv4-mapped IPv6 address is treated as its IPv4 form by all three.
        #[test]
        fn relay_subnet_and_netrestrict_agree_on_every_ip_class(
            sender in address(),
            addr in address(),
            bits in 0u8..=32,
        ) {
            // 0.0.0.0 sits in 0/8, which geth's IsLAN counts; it is never relayed either way
            let lan_v4_zero = |ip: IpAddr| ip.to_canonical() == IpAddr::V4(Ipv4Addr::UNSPECIFIED);
            let cs = if lan_v4_zero(sender) { Class::Lan } else { class(sender) };
            let ca = class(addr);
            proptest::prop_assert_eq!(relay_ok(sender, addr), relay_expected(cs, ca), "{} from {}", addr, sender);
            let lan = ca == Class::Lan || lan_v4_zero(addr);
            proptest::prop_assert_eq!(subnet(addr).is_none(), lan, "{}", addr);
            for (s, a) in [(mapped(sender), addr), (sender, mapped(addr)), (mapped(sender), mapped(addr))] {
                proptest::prop_assert_eq!(relay_ok(s, a), relay_ok(sender, addr));
                proptest::prop_assert_eq!(subnet(a), subnet(addr));
            }
            // a network around `addr` holds it in both forms and never holds the other family
            let width = if addr.to_canonical().is_ipv4() { bits } else { bits * 4 };
            let r: crate::netrestrict::NetRestrict =
                format!("{}/{width}", addr.to_canonical()).parse().unwrap();
            proptest::prop_assert!(crate::netrestrict::allowed(Some(&r), addr));
            proptest::prop_assert!(crate::netrestrict::allowed(Some(&r), mapped(addr)));
            let other = match addr.to_canonical() {
                IpAddr::V4(_) => IpAddr::V6(std::net::Ipv6Addr::from(1u128 << 127)),
                IpAddr::V6(_) => IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
            };
            proptest::prop_assert!(!crate::netrestrict::allowed(Some(&r), other));
            proptest::prop_assert_eq!(
                crate::netrestrict::allowed(Some(&r), sender),
                crate::netrestrict::allowed(Some(&r), mapped(sender))
            );
        }
    }

    fn far(i: u32) -> Node {
        let mut id = [0u8; 64];
        id[..4].copy_from_slice(&i.to_be_bytes());
        id[63] = 1;
        Node {
            id: B512::from(id),
            addr: addr(9),
            tcp: 1,
        }
    }

    /// Fills one bucket and returns (members, others in the same bucket).
    fn full_bucket(t: &mut Table) -> (Vec<Node>, Vec<Node>) {
        let b0 = t.bucket(&keccak256(far(0).id));
        let same: Vec<Node> = (0..5000u32)
            .map(far)
            .filter(|n| t.bucket(&keccak256(n.id)) == b0)
            .collect();
        let (m, o) = same.split_at(BUCKET_SIZE);
        for n in m {
            assert!(t.insert(n.clone(), NOW));
        }
        (m.to_vec(), o.to_vec())
    }

    #[test]
    fn full_bucket_with_a_dead_member_admits_a_verified_replacement() {
        let mut t = Table::new(&peer_id(&key(1)));
        let (members, others) = full_bucket(&mut t);
        // a full bucket refuses, but keeps a bounded list of replacements
        for n in others.iter().take(MAX_REPLACEMENTS + 5) {
            assert!(!t.insert(n.clone(), NOW));
        }
        assert_eq!(t.replacements(), MAX_REPLACEMENTS);
        let newest = &others[MAX_REPLACEMENTS + 4];
        // the dead member survives MAX_FAILS - 1 failures, then the newest replacement steps in
        for _ in 1..MAX_FAILS {
            assert!(!t.fail(&members[0].id));
        }
        assert!(t.get(&members[0].id).is_some());
        assert!(t.fail(&members[0].id));
        assert!(t.get(&members[0].id).is_none());
        assert!(t.get(&newest.id).is_some());
        assert_eq!(t.len(), BUCKET_SIZE);
        assert_eq!(t.replacements(), MAX_REPLACEMENTS - 1);
        // a pong resets the failure count
        t.fail(&members[1].id);
        t.insert(members[1].clone(), NOW + 1);
        for _ in 1..MAX_FAILS {
            assert!(!t.fail(&members[1].id));
        }
    }

    #[test]
    fn revalidation_is_one_probe_per_tick_and_drops_silent_nodes() {
        let mut d = Discv4::new(key(1), addr(1), 1);
        let (members, _) = full_bucket(&mut d.table);
        let mut out = Vec::new();
        // nothing is due before REVALIDATE_MS
        d.revalidate(NOW + REVALIDATE_MS - 1, &mut out);
        assert!(out.is_empty());
        // each tick: the earlier probe times out, one new probe is sent
        let mut t = NOW + REVALIDATE_MS;
        let ticks = usize::from(MAX_FAILS) * members.len();
        for _ in 0..ticks {
            d.expire(t);
            d.revalidate(t, &mut out);
            t += 5_000;
        }
        d.expire(t);
        assert_eq!(out.len(), ticks, "one ping per tick");
        assert!(d.pings.len() <= 1);
        // nobody answered: the bucket emptied after MAX_FAILS probes each
        assert!(d.table.is_empty(), "{}", d.table.len());
    }

    /// the ENR carries the advertised address, and its sequence rises when it changes.
    #[test]
    fn enr_follows_the_advertised_address_with_a_rising_sequence() {
        // [sig, seq, k, v, ...]: the sequence and the value of `key`
        fn fields(rec: &[u8]) -> (u64, Option<Vec<u8>>, Option<u16>) {
            let mut b = rec;
            let h = alloy_rlp::Header::decode(&mut b).unwrap();
            assert!(h.list);
            let _sig = Bytes::decode(&mut b).unwrap();
            let seq = u64::decode(&mut b).unwrap();
            let (mut ip, mut udp) = (None, None);
            while !b.is_empty() {
                let k = Bytes::decode(&mut b).unwrap();
                match k.as_ref() {
                    b"ip" | b"ip6" | b"id" | b"secp256k1" => {
                        let v = Bytes::decode(&mut b).unwrap();
                        if k.as_ref() == b"ip" {
                            ip = Some(v.to_vec());
                        }
                    }
                    b"udp" => udp = Some(u16::decode(&mut b).unwrap()),
                    _ => {
                        let _ = u64::decode(&mut b).unwrap();
                    }
                }
            }
            (seq, ip, udp)
        }
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 30303);
        let mut d = Discv4::new(key(1), bind, 30303);
        let (s0, ip0, _) = fields(&d.local_enr());
        assert!(s0 > 1, "a restart signs a higher sequence than 1");
        assert_eq!(ip0, None, "an unspecified bind has no ip key");
        let public = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        d.set_advertised(public, 30304, 30303);
        let (s1, ip1, udp1) = fields(&d.local_enr());
        assert!(s1 > s0);
        assert_eq!(ip1, Some(vec![203, 0, 113, 9]));
        assert_eq!(udp1, Some(30304));
        // the same address again changes nothing
        d.set_advertised(public, 30304, 30303);
        assert_eq!(fields(&d.local_enr()).0, s1);
        d.set_advertised(public, 30304, 30305);
        assert!(fields(&d.local_enr()).0 > s1);
    }

    /// a stream of Pings from new keys fills only the bond-back quota; revalidation and
    /// our own pings still go out, and the dropped bond-backs are counted.
    #[test]
    fn replayed_ping_sends_one_bond_back() {
        let mut d = Discv4::new(key(1), addr(1), 1);
        let victim = addr(9);
        let (ping, _) = encode_typed(
            &key(2),
            &Packet::Ping {
                version: 4,
                from: Endpoint::new(victim, victim.port()),
                to: Endpoint::new(addr(1), 0),
                expiration: 1 << 62,
            },
            PING_XDC,
        );
        let mut out = Vec::new();
        for _ in 0..1000 {
            d.handle(NOW, victim, &ping, &mut out).unwrap();
        }
        assert_eq!(out.iter().filter(|(_, p)| p[HEAD] == PONG).count(), 1000);
        // one bond-back ping while it waits, not one per replay
        assert_eq!(out.len(), 1001);
    }

    #[test]
    fn inbound_pings_cannot_starve_revalidation() {
        let mut d = Discv4::new(key(1), addr(1), 1);
        let (members, _) = full_bucket(&mut d.table);
        let ping_from = |i: u32, from: SocketAddr| {
            let mut k = [0x55u8; 32];
            k[..4].copy_from_slice(&i.to_be_bytes());
            let key = SecretKey::from_secret_bytes(k).unwrap();
            encode_typed(
                &key,
                &Packet::Ping {
                    version: 4,
                    from: Endpoint::new(from, from.port()),
                    to: Endpoint::new(addr(1), 0),
                    expiration: NOW / 1000 + 20,
                },
                PING_XDC,
            )
            .0
        };
        let mut out = Vec::new();
        for i in 0..1000 {
            d.handle(NOW, addr(9), &ping_from(i, addr(9)), &mut out)
                .unwrap();
        }
        let backs = d.pings.values().filter(|p| p.bond_back).count();
        assert_eq!(backs, MAX_BOND_BACK);
        assert_eq!(
            d.dropped_pings(),
            1000 - u64::try_from(MAX_BOND_BACK).unwrap()
        );
        // every Ping still got its Pong
        assert_eq!(out.iter().filter(|(_, p)| p[HEAD] == PONG).count(), 1000);
        out.clear();
        d.revalidate(NOW + REVALIDATE_MS, &mut out);
        assert_eq!(out.len(), 1, "the revalidation ping is sent");
        assert!(members
            .iter()
            .any(|m| d.pings.contains_key(&(m.id, m.addr))));
        // our own pings fill the rest of MAX_PENDING
        for i in 0..MAX_PENDING {
            let mut id = [0xaau8; 64];
            id[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
            d.ping(NOW, addr(2), B512::from(id), &mut out);
        }
        assert_eq!(d.pings.len(), MAX_PENDING);
        // one public /24 holds at most MAX_BOND_BACK_PER_SUBNET bond-backs
        let mut d = Discv4::new(key(1), addr(1), 1);
        let public = |h: u8| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, h)), 30_303);
        for i in 0..50u32 {
            let from = public(u8::try_from(i % 200 + 1).unwrap());
            d.handle(NOW, from, &ping_from(i, from), &mut out).unwrap();
        }
        assert_eq!(d.pings.len(), MAX_BOND_BACK_PER_SUBNET);
        let other = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 30_303);
        d.handle(NOW, other, &ping_from(5000, other), &mut out)
            .unwrap();
        assert_eq!(d.pings.len(), MAX_BOND_BACK_PER_SUBNET + 1);
        // the quota frees after RESP_TIMEOUT_MS
        d.expire(NOW + RESP_TIMEOUT_MS);
        assert!(d.pings.is_empty());
    }

    #[test]
    fn stale_bond_does_not_authorize_findnode() {
        let mut net = Net::new(2);
        net.ping(1, 2);
        net.run();
        let id2 = net.id(2);
        let later = NOW + BOND_EXPIRATION_MS;
        let a = &net.nodes[&addr(1)];
        assert!(a.table().bonded(&id2, NOW).is_some());
        assert!(a.table().bonded(&id2, later).is_none());
        // node 2 asks node 1 after the bond expired: no neighbors are sent
        let (req, _) = encode(
            &key(2),
            &Packet::FindNode {
                target: id2,
                expiration: later / 1000 + EXPIRATION_S,
            },
        );
        let mut out = Vec::new();
        let d = net.nodes.get_mut(&addr(1)).unwrap();
        assert!(matches!(
            d.handle(later, addr(2), &req, &mut out),
            Err(DiscError::UnknownNode)
        ));
        assert!(out.is_empty());
        // a ping from it is answered with a pong and a new bonding ping
        let (ping, _) = encode(
            &key(2),
            &Packet::Ping {
                version: 4,
                from: Endpoint::new(addr(2), 30_002),
                to: Endpoint::new(addr(1), 0),
                expiration: later / 1000 + EXPIRATION_S,
            },
        );
        d.handle(later, addr(2), &ping, &mut out).unwrap();
        assert_eq!(out.len(), 2);
    }

    fn pub_node(i: u32, ip: [u8; 4]) -> Node {
        let mut id = [0u8; 64];
        id[..4].copy_from_slice(&i.to_be_bytes());
        id[63] = 1;
        Node {
            id: B512::from(id),
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), 30_303),
            tcp: 30_303,
        }
    }

    #[test]
    fn one_subnet_cannot_fill_the_table() {
        let me = peer_id(&key(1));
        let mut t = Table::new(&me);
        for i in 0..2000u32 {
            t.insert(pub_node(i, [8, 8, 8, 1]), NOW);
        }
        assert_eq!(t.len(), TABLE_SUBNET_LIMIT);
        for b in &t.buckets {
            assert!(b.len() <= BUCKET_SUBNET_LIMIT);
        }
        // another address in the same /24 counts against the same group
        assert!(!(2000..3000u32).any(|i| t.insert(pub_node(i, [8, 8, 8, 200]), NOW)));
        // diverse endpoints are still admitted
        let diverse = (0..200u32)
            .filter(|i| {
                t.insert(
                    pub_node(10_000 + i, [9, u8::try_from(*i).unwrap(), 0, 1]),
                    NOW,
                )
            })
            .count();
        // (bounded only by bucket capacity: the ids crowd into the farthest buckets)
        assert!(diverse >= 40, "{diverse}");
        assert!(t.len() <= BUCKETS * BUCKET_SIZE);
    }

    #[test]
    fn refresh_and_endpoint_change_keep_subnet_counts() {
        let me = peer_id(&key(1));
        let mut t = Table::new(&me);
        let ins: Vec<Node> = (0..2000u32)
            .map(|i| pub_node(i, [8, 8, 8, 1]))
            .filter(|n| t.insert(n.clone(), NOW))
            .collect();
        assert_eq!(ins.len(), TABLE_SUBNET_LIMIT);
        // re-inserting a member (same or a new address in its subnet) is a refresh, not a new entry
        assert!(t.insert(ins[0].clone(), NOW));
        let mut moved = ins[0].clone();
        moved.addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 30_303);
        assert!(t.insert(moved.clone(), NOW));
        assert_eq!(t.get(&moved.id).map(|n| n.addr), Some(moved.addr));
        assert_eq!(t.len(), TABLE_SUBNET_LIMIT);
        // moving out of the subnet frees a slot for a new member
        moved.addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 30_303);
        assert!(t.insert(moved, NOW));
        assert!((5000..7000u32).any(|i| t.insert(pub_node(i, [8, 8, 8, 1]), NOW)));
        // a member of a full subnet cannot move into another full subnet; it stays as it was
        let full: Vec<Node> = (7000..9000u32)
            .map(|i| pub_node(i, [7, 7, 7, 1]))
            .filter(|n| t.insert(n.clone(), NOW))
            .collect();
        assert_eq!(full.len(), TABLE_SUBNET_LIMIT);
        let mut jump = ins[1].clone();
        jump.addr = full[0].addr;
        assert!(!t.insert(jump, NOW));
        assert_eq!(t.get(&ins[1].id).map(|n| n.addr), Some(ins[1].addr));
    }

    #[test]
    fn lan_addresses_are_exempt_and_v6_groups_by_48() {
        assert_eq!(subnet(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))), None);
        assert_eq!(subnet(IpAddr::V4(Ipv4Addr::LOCALHOST)), None);
        assert_eq!(subnet("fd00::1".parse().unwrap()), None);
        assert_eq!(subnet("fe80::1".parse().unwrap()), None);
        assert_eq!(
            subnet("::ffff:8.8.8.8".parse().unwrap()),
            subnet(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)))
        );
        assert_eq!(
            subnet("2001:db8:1::1".parse().unwrap()),
            subnet("2001:db8:1:ffff::2".parse().unwrap())
        );
        assert_ne!(
            subnet("2001:db8:1::1".parse().unwrap()),
            subnet("2001:db8:2::1".parse().unwrap())
        );
    }

    #[test]
    fn ip_tracker_needs_three_agreeing_reporters_in_the_window() {
        let mut t = IpTracker::default();
        let rep = |i: u8| IpAddr::V4(Ipv4Addr::new(9, i, 0, 1));
        let ext = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let other = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        t.add(rep(1), ext, NOW);
        t.add(rep(2), ext, NOW);
        // the same reporter twice is one statement
        t.add(rep(2), ext, NOW);
        t.add(rep(3), other, NOW);
        assert_eq!(t.predict(NOW), None);
        t.add(rep(4), ext, NOW);
        assert_eq!(t.predict(NOW), Some(ext));
        // a reporter that changes its statement moves its vote
        t.add(rep(4), other, NOW + 1);
        assert_eq!(t.predict(NOW + 1), None);
        t.add(rep(5), ext, NOW + 1);
        assert_eq!(t.predict(NOW + 1), Some(ext));
        // statements expire
        assert_eq!(t.predict(NOW + IP_WINDOW_MS), None);
        t.add(rep(6), IpAddr::V4(Ipv4Addr::UNSPECIFIED), NOW);
        assert!(!t.statements.contains_key(&subnet(rep(6)).ok_or(rep(6))));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(8))]

        /// However many reporters flood in, the map stays at its cap and three
        /// honest statements stay in it. They are the oldest, so a full map that evicted the
        /// oldest statement (as an older version did) would lose them.
        #[test]
        fn ip_tracker_stays_capped_and_keeps_honest_statements(
            first in 0u32..60_000,
            extra in 100usize..400,
        ) {
            let honest = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
            let forged = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
            let mut t = IpTracker::default();
            for i in 1..=3 {
                t.add(IpAddr::V4(Ipv4Addr::new(9, i, 0, 1)), honest, NOW - 1);
            }
            for i in 0..IpTracker::MAX + extra {
                let o = (first + u32::try_from(i).unwrap()).to_be_bytes();
                t.add(IpAddr::V4(Ipv4Addr::new(6, o[2], o[3], 1)), forged, NOW);
            }
            proptest::prop_assert!(t.statements.len() <= IpTracker::MAX);
            let kept = t.statements.values().filter(|(ip, _)| *ip == honest).count();
            proptest::prop_assert_eq!(kept, 3);
        }
    }

    #[test]
    fn ip_tracker_counts_one_reporter_per_subnet() {
        let honest = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let forged = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
        let mut t = IpTracker::default();
        for i in 1..=3 {
            t.add(IpAddr::V4(Ipv4Addr::new(9, i, 0, 1)), honest, NOW);
        }
        // one /24 with 1,100 addresses (or node ids) is one reporter and evicts nobody
        for i in 0..1_100u32 {
            let o = i.to_be_bytes();
            t.add(IpAddr::V4(Ipv4Addr::new(5, 5, 5, o[3])), forged, NOW);
        }
        assert_eq!(t.predict(NOW), Some(honest));
        // many /24s are many reporters, but a full map keeps the honest statements
        for i in 0..1_100u32 {
            let o = i.to_be_bytes();
            t.add(IpAddr::V4(Ipv4Addr::new(6, o[2], o[3], 1)), forged, NOW);
        }
        assert_eq!(t.statements.len(), IpTracker::MAX);
        let honest_left = t
            .statements
            .values()
            .filter(|(ip, _)| *ip == honest)
            .count();
        assert_eq!(honest_left, 3);
        // LAN reporters do not count for a public address, but do for a LAN one
        let mut t = IpTracker::default();
        let lan = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        for i in 1..=3 {
            t.add(IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)), honest, NOW);
            t.add(IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)), lan, NOW + 1);
        }
        assert_eq!(t.predict(NOW + 1), Some(lan));
        let mut t = IpTracker::default();
        for i in 1..=3 {
            t.add(IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)), honest, NOW);
        }
        assert_eq!(t.predict(NOW), None);
    }

    #[test]
    fn verified_pongs_feed_the_external_ip() {
        let mut net = Net::new(4);
        for b in 2..=4 {
            net.ping(1, b);
        }
        net.run();
        let me = net.nodes.get_mut(&addr(1)).unwrap();
        assert_eq!(me.external_ip(NOW), Some(addr(1).ip()));
        // node 2 has heard from one node only
        assert_eq!(net.nodes.get_mut(&addr(2)).unwrap().external_ip(NOW), None);
    }

    #[test]
    fn allowlist_drops_packets_from_unlisted_nodes() {
        let mut net = Net::new(3);
        // node 1 talks only to node 2; node 3 is unlisted
        let listed = vec![net.id(2)];
        net.nodes
            .get_mut(&addr(1))
            .unwrap()
            .set_allowlist(Some(listed));
        net.ping(3, 1);
        net.run();
        // node 1 must send nothing (no pong, no ping back)
        let from1: Vec<u8> = net
            .log
            .iter()
            .filter(|(from, _, _)| *from == addr(1))
            .map(|l| l.2)
            .collect();
        assert!(
            from1.is_empty(),
            "unlisted peer got a discv4 reply: {from1:?}"
        );
        assert!(
            net.errors
                .iter()
                .any(|(to, e)| *to == addr(1) && *e == DiscError::NotAllowed),
            "{:?}",
            net.errors
        );
        assert!(net.nodes[&addr(1)].table().get(&net.id(3)).is_none());

        // a listed peer still bonds
        let mut net = Net::new(2);
        let listed = vec![net.id(2)];
        net.nodes
            .get_mut(&addr(1))
            .unwrap()
            .set_allowlist(Some(listed));
        net.ping(2, 1);
        net.run();
        assert!(net.nodes[&addr(1)].table().get(&net.id(2)).is_some());
        assert!(net.nodes[&addr(2)].table().get(&net.id(1)).is_some());
    }

    /// Pings are kept by (id, endpoint), so a ping to the same id at another IP or
    /// at its real IP with a wrong port (a Neighbors entry) neither replaces nor blocks the ping
    /// to the real one, in either order.
    #[test]
    fn a_ping_to_another_address_neither_replaces_nor_blocks_the_real_one() {
        let wrong_port = SocketAddr::new(addr(2).ip(), addr(2).port() + 1);
        for (wrong, wrong_first) in [addr(3), wrong_port]
            .into_iter()
            .flat_map(|w| [(w, false), (w, true)])
        {
            let mut net = Net::new(3);
            let y = net.id(2);
            let mut stray = Vec::new();
            if wrong_first {
                let a = net.nodes.get_mut(&addr(1)).unwrap();
                a.ping(NOW, wrong, y, &mut stray);
            }
            net.ping(1, 2);
            if !wrong_first {
                let a = net.nodes.get_mut(&addr(1)).unwrap();
                a.ping(NOW, wrong, y, &mut stray);
            }
            assert_eq!(stray.len(), 1, "both pings are sent");
            net.run();
            // the honest Pong matches its own ping, not the one to the wrong endpoint
            assert!(
                net.errors.is_empty(),
                "{wrong} first={wrong_first}: {:?}",
                net.errors
            );
            let a = &net.nodes[&addr(1)];
            assert_eq!(a.table().get(&y).map(|n| n.addr), Some(addr(2)));
            assert_eq!(a.dropped_pings, 0);
        }
    }

    type Pairs = Vec<(Vec<u8>, Vec<u8>)>;

    /// Splits a v4 ENR into its signature, the signed content (`seq, k, v, ...` without the list
    /// header), the sequence and the key/value pairs (raw values with their RLP headers).
    fn split_record(rec: &[u8]) -> (Vec<u8>, Vec<u8>, u64, Pairs) {
        let mut b = rec;
        let outer = alloy_rlp::Header::decode(&mut b).unwrap();
        assert!(outer.list);
        assert_eq!(
            b.len(),
            outer.payload_length,
            "one record, nothing after it"
        );
        let sig = alloy_rlp::Header::decode_bytes(&mut b, false)
            .unwrap()
            .to_vec();
        let content = b.to_vec();
        let seq = u64::decode(&mut b).unwrap();
        let mut pairs = Vec::new();
        while !b.is_empty() {
            let k = alloy_rlp::Header::decode_bytes(&mut b, false)
                .unwrap()
                .to_vec();
            let start = b;
            let h = alloy_rlp::Header::decode(&mut b).unwrap();
            b = &b[h.payload_length..];
            pairs.push((k, start[..start.len() - b.len()].to_vec()));
        }
        (sig, content, seq, pairs)
    }

    /// [`split_record`], after checking the signature over `[seq, k, v, ...]` against the record's
    /// `secp256k1` key.
    fn open_record(rec: &[u8]) -> (u64, Pairs) {
        let (sig, content, seq, pairs) = split_record(rec);
        let mut signed = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: content.len(),
        }
        .encode(&mut signed);
        signed.extend_from_slice(&content);
        let pk = pairs
            .iter()
            .find(|(k, _)| k == b"secp256k1")
            .map(|(_, v)| {
                let mut v = v.as_slice();
                alloy_rlp::Header::decode_bytes(&mut v, false)
                    .unwrap()
                    .to_vec()
            })
            .unwrap();
        let pk = secp256k1::PublicKey::from_slice(&pk).unwrap();
        secp256k1::ecdsa::Signature::from_compact(&sig)
            .unwrap()
            .verify(Message::from_digest(keccak256(&signed).0), &pk)
            .expect("the record signature verifies");
        (seq, pairs)
    }

    fn keys_sorted(pairs: &[(Vec<u8>, Vec<u8>)]) -> bool {
        pairs.windows(2).all(|w| w[0].0 < w[1].0)
    }

    /// the `client` value is `[name, version]` with the crate version: two ASCII elements, no build
    /// or commit element, and the reader gives back the same name and version.
    #[test]
    fn enr_client_value_is_name_and_version_only() {
        let raw = enr_client_value();
        let list: Vec<Bytes> = Decodable::decode(&mut raw.as_slice()).unwrap();
        assert_eq!(list.len(), 2, "no BuildVersion element");
        assert_eq!(list[0].as_ref(), ENR_CLIENT_NAME.as_bytes());
        assert_eq!(list[1].as_ref(), env!("CARGO_PKG_VERSION").as_bytes());
        let v = crate::enr_client::parse(&raw).unwrap();
        assert_eq!(
            (v.name.as_str(), v.version.as_str()),
            (ENR_CLIENT_NAME, env!("CARGO_PKG_VERSION"))
        );
        assert!(!ENR_CLIENT_NAME.contains(' '));
        assert!(
            v.version
                .split('.')
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())),
            "the version is the plain crate version, never a hash: {}",
            v.version
        );
        assert_eq!(
            crate::enr_client::label(&v.name),
            8,
            "our own name is a known label"
        );
    }

    /// the record of the EIP-7636 test case (`enr:-MO4QBn4...`, decoded) carries
    /// `["Nethermind", "1.9.53", "7fcb567"]` under `client`, sorted before `id`.
    #[test]
    fn the_eip_test_record_carries_its_client_entry() {
        let rec = alloy_primitives::hex::decode(concat!(
            "f8c3b84019f8385fb2f9da942e0e1638895cf20400b7e6ab95d3457b4fd84381cd5f6f230ed838d718c3c8",
            "a7c25c67d968f37dec8f8c09fa2078af754f2aa6593a5bd3f00286636c69656e74da8a4e65746865726d69",
            "6e6486312e392e35338737666362353637826964827634826970847f0000018369703690000000000000000",
            "0000000000000000189736563703235366b31a1029fe4d3742c1f64fe17809caaf0bc688fe4a01282058032",
            "d504452a424e079c0a8375647082232c847564703682232c",
        ))
        .unwrap();
        let (_, _, _, pairs) = split_record(&rec);
        assert!(keys_sorted(&pairs));
        assert_eq!(pairs[0].0, ENR_CLIENT_KEY.as_bytes());
        let e = crate::enr_client::parse(&pairs[0].1).unwrap();
        assert_eq!(
            (e.name.as_str(), e.version.as_str()),
            ("Nethermind", "1.9.53")
        );
    }

    /// our signed record round-trips with and without the `client` entry: the signature verifies,
    /// the keys stay sorted with `client` first, and each change raises the sequence.
    #[test]
    fn local_enr_round_trips_with_and_without_the_client_entry() {
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 30303);
        let mut d = Discv4::new(key(1), bind, 30303);
        d.set_eth_fork(Some(crate::eth::StatusForkId {
            hash: [1, 2, 3, 4],
            next: 9,
        }));
        let (s0, p0) = open_record(&d.local_enr());
        assert!(keys_sorted(&p0));
        assert!(
            p0.iter().all(|(k, _)| k != ENR_CLIENT_KEY.as_bytes()),
            "off by default"
        );

        d.set_enr_client(true);
        let (s1, p1) = open_record(&d.local_enr());
        assert!(s1 > s0);
        assert!(keys_sorted(&p1));
        assert_eq!(p1[0].0, ENR_CLIENT_KEY.as_bytes(), "client sorts first");
        assert_eq!(p1[1].0, b"eth");
        assert_eq!(p1[0].1, enr_client_value());
        assert_eq!(&p1[1..], &p0[..], "the other entries are unchanged");
        d.set_enr_client(true);
        assert_eq!(
            open_record(&d.local_enr()).0,
            s1,
            "the same setting changes nothing"
        );

        d.set_enr_client(false);
        let (s2, p2) = open_record(&d.local_enr());
        assert!(s2 > s1);
        assert_eq!(p2, p0, "turning it off drops the entry");
    }

    /// the largest record we sign (`client`, `eth` with the widest fork id, an IPv6 address, the
    /// highest sequence and ports) stays under the EIP-778 limit of 300 bytes, keys sorted.
    #[test]
    fn largest_local_enr_with_the_client_entry_stays_under_300_bytes() {
        let ip = IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0xdb8, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ));
        let fork = crate::eth::StatusForkId {
            hash: [0xff; 4],
            next: u64::MAX,
        };
        let client = enr_client_value();
        let rec = encode_local_enr(
            &key(7),
            u64::MAX,
            ip,
            u16::MAX,
            u16::MAX,
            Some(fork),
            Some(&client),
        );
        assert!(rec.len() < 300, "record is {} bytes", rec.len());
        let (seq, pairs) = open_record(&rec);
        assert_eq!(seq, u64::MAX);
        assert!(keys_sorted(&pairs));
        let keys: Vec<&[u8]> = pairs.iter().map(|(k, _)| k.as_slice()).collect();
        assert_eq!(
            keys,
            [
                b"client".as_slice(),
                b"eth",
                b"id",
                b"ip6",
                b"secp256k1",
                b"tcp",
                b"udp"
            ]
        );
    }

    /// with the entry off, the record is byte-identical to one that never had the setting:
    /// turning it off changes neither the sequence nor a byte, and a turn on then off restores
    /// every key and value but the sequence.
    #[test]
    fn a_record_with_the_client_entry_off_is_byte_identical() {
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 30303);
        let mut d = Discv4::new(key(3), bind, 30303);
        let before = d.local_enr();
        d.set_enr_client(false);
        assert_eq!(
            d.local_enr(),
            before,
            "off on a fresh record changes nothing"
        );
        let (seq, pairs) = open_record(&before);
        d.set_enr_client(true);
        assert_ne!(d.local_enr(), before);
        d.set_enr_client(false);
        let (seq2, pairs2) = open_record(&d.local_enr());
        assert!(seq2 > seq);
        assert_eq!(pairs2, pairs);
        let same = encode_local_enr(&key(3), seq2, bind.ip(), 30303, 30303, None, None);
        assert_eq!(
            d.local_enr(),
            same,
            "the same bytes as a record built without the entry"
        );
    }
}
