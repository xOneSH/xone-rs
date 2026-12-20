//! RLPx session over `reth-ecies` (unmodified): the p2p Hello, capability matching, snappy,
//! Ping/Pong, Disconnect, and the message frame codec (`rlp(code) ++ snappy(body)`).
//! geth-XDC: `p2p/peer.go:41-70` (constants, Hello), `p2p/transport.go:39,130-160`
//! (handshake timeout, snappy from p2p version 5), `p2p/rlpx/rlpx.go:146-160` (decompressed
//! size check before allocation), `p2p/peer_error.go:60-75` (disconnect reasons).

#[cfg(feature = "rlpx-pq")]
use crate::ecies_pq::{
    kem::{counters::Armed, PqOpts},
    stream::ECIESStream,
};
use alloy_primitives::B512;
use alloy_rlp::{Decodable, Encodable, RlpDecodable, RlpEncodable};
use futures::{SinkExt, StreamExt};
#[cfg(not(feature = "rlpx-pq"))]
use reth_ecies::stream::ECIESStream;
use secp256k1::{PublicKey, SecretKey};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;

use crate::{eth, NetError};

pub use reth_network_peers::PeerId;

/// Message codes below this belong to the base p2p protocol (`p2p/peer.go:43`). `eth` sorts first
/// of the capabilities we offer, so eth codes start here.
pub const BASE_LEN: u64 = 16;
/// Base protocol version; snappy is on from 5 (`p2p/peer.go:42,46`).
pub const P2P_VERSION: u64 = 5;
/// Cap on Hello, Disconnect, Ping and Pong bodies (ADR-007 section 5: Status and Hello 4 KiB).
pub const BASE_MAX: usize = 4096;

pub const HELLO: u64 = 0x00;
pub const DISCONNECT: u64 = 0x01;
pub const PING: u64 = 0x02;
pub const PONG: u64 = 0x03;

/// The node id of a secret key.
pub fn peer_id(key: &SecretKey) -> PeerId {
    reth_network_peers::pk2id(&PublicKey::from_secret_key(key))
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Cap {
    pub name: String,
    pub version: u64,
}

impl Cap {
    pub fn eth(version: u64) -> Self {
        Self {
            name: "eth".into(),
            version,
        }
    }
}

/// A capability offered next to `eth`. Its codes follow the eth codes in name order
/// (`matchProtocols`, `p2p/peer.go:438-459`: sorted by name, each gets the next `Length` codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sub {
    /// snap/1, 8 messages (`eth/protocols/snap/protocol.go:45`).
    Snap,
    /// snap/2 (EIP-8189), 10 messages: snap/1 plus GetAccessLists / AccessLists.
    Snap2,
    /// xpre/1, xOne's preimage extension (`spec/snap/preimages.md`): 2 messages. Not in geth;
    /// a peer that does not offer it never sees its codes.
    Xpre,
}

impl Sub {
    /// In name order, which is the order of their codes.
    pub const ALL: [Sub; 2] = [Sub::Snap, Sub::Xpre];

    pub fn cap(self) -> Cap {
        let name = match self {
            Sub::Snap | Sub::Snap2 => "snap",
            Sub::Xpre => "xpre",
        };
        Cap {
            name: name.into(),
            version: match self {
                Sub::Snap2 => 2,
                _ => 1,
            },
        }
    }

    /// Capabilities advertised for this subprotocol (highest version first).
    pub fn offer(self) -> Vec<Cap> {
        match self {
            Sub::Snap2 => vec![self.cap(), Sub::Snap.cap()],
            // snap/1 only by default: two xOne nodes must keep snap/1 so GetTrieNodes
            // healing still works. Hive / Ethereum testers opt in via Config.offer_snap2.
            _ => vec![self.cap()],
        }
    }

    pub fn is_xpre(self) -> bool {
        matches!(self, Sub::Xpre)
    }

    /// Number of message codes.
    pub fn codes(self) -> u64 {
        match self {
            Sub::Snap => 8,
            Sub::Snap2 => 10,
            Sub::Xpre => 2,
        }
    }

    /// Even codes are requests, odd codes their answers (snap/1 and xpre/1 alike).
    pub fn is_request(self, code: u64) -> bool {
        let _ = self;
        code.is_multiple_of(2)
    }
}

/// `--rlpx.pq` (BEP-708 section 7, `docs/pq/hybrid-kem.md` section 3): `off` is v4 only (the default),
/// `compat` offers v5 to peers whose verified ENR has `pqkex >= 1` and answers v5 when offered, `on`
/// always offers v5, `strict` aborts anything that is not v5.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PqMode {
    #[default]
    Off,
    Compat,
    On,
    Strict,
}

impl PqMode {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "off" => Self::Off,
            "compat" => Self::Compat,
            "on" => Self::On,
            "strict" => Self::Strict,
            _ => return None,
        })
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Compat => "compat",
            Self::On => "on",
            Self::Strict => "strict",
        }
    }
}

static PQ_MODE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Set once at startup from `--rlpx.pq`, after [`validate_pq`]. Without the `rlpx-pq` feature the
/// handshake ignores it.
pub fn set_pq_mode(m: PqMode) {
    PQ_MODE.store(
        match m {
            PqMode::Off => 0,
            PqMode::Compat => 1,
            PqMode::On => 2,
            PqMode::Strict => 3,
        },
        std::sync::atomic::Ordering::Relaxed,
    );
}

pub fn pq_mode() -> PqMode {
    match PQ_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        1 => PqMode::Compat,
        2 => PqMode::On,
        3 => PqMode::Strict,
        _ => PqMode::Off,
    }
}

/// Whether `--rlpx.pq` may run on this chain: devnets 551 and 2040, QNet (5051), or an id no built-in network (Ephemery included) uses.
/// An allowlist: a new built-in network is refused until the owner decides.
fn pq_chain_allowed(chain_id: u64) -> bool {
    use xone_chainspec::{EthereumNetwork, Network};
    if matches!(chain_id, 551 | 2040 | xone_chainspec::QNET_CHAIN_ID) {
        return true;
    }
    let builtin = Network::ALL.iter().any(|n| n.spec().chain_id == chain_id)
        || EthereumNetwork::ALL
            .iter()
            .any(|n| n.chain_id() == chain_id);
    // Ephemery is built in too, but its id moves with each reset (base + iteration).
    let ephemery = (xone_chainspec::ephemery::CHAIN_ID_BASE..).contains(&chain_id)
        && chain_id - xone_chainspec::ephemery::CHAIN_ID_BASE < 100_000;
    !builtin && !ephemery
}

/// Whether this crate was built with `rlpx-pq`. Cargo unifies features per build, so a crate that
/// depends on this one can be built without the feature while the transport has it (for example
/// `cargo test --workspace`, where the fuzz package turns it on); ask here what the transport does.
pub const PQ_BUILT: bool = cfg!(feature = "rlpx-pq");

/// Startup check for `--rlpx.pq`: anything but `off` needs the `rlpx-pq` feature and is refused on
/// every built-in network except devnets 551 and 2040 and QNet 5051.
pub fn validate_pq(mode: PqMode, chain_id: u64) -> Result<(), String> {
    if mode == PqMode::Off {
        return Ok(());
    }
    if !pq_chain_allowed(chain_id) {
        return Err(format!(
            "--rlpx.pq {} is refused on chain {chain_id}: the hybrid RLPx handshake is devnet-only",
            mode.as_str()
        ));
    }
    if !cfg!(feature = "rlpx-pq") {
        return Err(format!(
            "--rlpx.pq {} needs a binary built with the rlpx-pq feature",
            mode.as_str()
        ));
    }
    Ok(())
}

/// Whether this process runs a hybrid (secp256k1 ECDH plus X25519MLKEM768) RLPx handshake: only in a
/// build with the default-off `rlpx-pq` feature and with `--rlpx.pq` other than `off`. The format is
/// BEP-708 RLPx v5, experimental and devnet-only (`docs/pq/hybrid-kem.md`).
pub fn pq_hybrid_enabled() -> bool {
    cfg!(feature = "rlpx-pq") && pq_mode() != PqMode::Off
}

/// Name of the capability whose version is the chain's PQ signature profile tag
/// (`ChainSpec::pq_profile_tag`). It has no messages: [`shared_subs`] never matches it, and a
/// peer that does not know it ignores it.
pub const PROFILE_CAP: &str = "xprof";

/// The `xprof` capability for profile tag `tag`.
pub fn profile_cap(tag: u32) -> Cap {
    Cap {
        name: PROFILE_CAP.into(),
        version: u64::from(tag),
    }
}

/// Whether the two Hello capability lists carry the same profile tag: both none (no profile row on
/// either side), or both the same. A peer on another profile, or without one while we have one,
/// would only fail every vote; it is refused at Hello instead.
pub fn profile_matches(local: &[Cap], remote: &[Cap]) -> bool {
    let tag = |caps: &[Cap]| {
        caps.iter()
            .find(|c| c.name == PROFILE_CAP)
            .map(|c| c.version)
    };
    tag(local) == tag(remote)
}

/// The eth-relative first code of each capability both sides offer, after the eth codes.
pub fn shared_subs(local: &[Cap], remote: &[Cap]) -> Vec<(Sub, u64)> {
    let mut base = eth::codes::message_count(shared_eth(local, remote).unwrap_or(101));
    let mut out = Vec::new();
    for s in Sub::ALL {
        if s == Sub::Snap {
            let v2 = Sub::Snap2.cap();
            let v1 = Sub::Snap.cap();
            if local.contains(&v2) && remote.contains(&v2) {
                out.push((Sub::Snap2, base));
                base += Sub::Snap2.codes();
                continue;
            }
            if local.contains(&v1) && remote.contains(&v1) {
                out.push((Sub::Snap, base));
                base += Sub::Snap.codes();
            }
            continue;
        }
        let c = s.cap();
        if local.contains(&c) && remote.contains(&c) {
            out.push((s, base));
            base += s.codes();
        }
    }
    out
}
/// p2p Hello (`p2p/peer.go:60-67`). Fields after `id` are ignored on decode, as geth does, and
/// are never sent.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable)]
pub struct Hello {
    pub version: u64,
    pub name: String,
    pub caps: Vec<Cap>,
    pub port: u64,
    pub id: B512,
}

impl Decodable for Hello {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let h = alloy_rlp::Header::decode(buf)?;
        if !h.list {
            return Err(alloy_rlp::Error::UnexpectedString);
        }
        if buf.len() < h.payload_length {
            return Err(alloy_rlp::Error::InputTooShort);
        }
        let (mut p, rest) = buf.split_at(h.payload_length);
        *buf = rest;
        let p = &mut p;
        Ok(Hello {
            version: Decodable::decode(p)?,
            name: Decodable::decode(p)?,
            caps: Decodable::decode(p)?,
            port: Decodable::decode(p)?,
            id: Decodable::decode(p)?,
        })
    }
}

/// Highest `eth` version offered by both sides (`matchProtocols`, `p2p/peer.go:438-459`).
pub fn shared_eth(local: &[Cap], remote: &[Cap]) -> Option<u64> {
    local
        .iter()
        .filter(|c| c.name == "eth" && remote.contains(c))
        .map(|c| c.version)
        .max()
}

/// Disconnect reasons (`p2p/peer_error.go:60-72`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
    Requested,
    NetworkError,
    ProtocolError,
    UselessPeer,
    TooManyPeers,
    AlreadyConnected,
    IncompatibleVersion,
    InvalidIdentity,
    Quitting,
    UnexpectedIdentity,
    SelfConnect,
    ReadTimeout,
    SubprotocolError,
}

impl DisconnectReason {
    pub fn code(self) -> u8 {
        use DisconnectReason::*;
        match self {
            Requested => 0,
            NetworkError => 1,
            ProtocolError => 2,
            UselessPeer => 3,
            TooManyPeers => 4,
            AlreadyConnected => 5,
            IncompatibleVersion => 6,
            InvalidIdentity => 7,
            Quitting => 8,
            UnexpectedIdentity => 9,
            SelfConnect => 10,
            ReadTimeout => 11,
            SubprotocolError => 0x10,
        }
    }

    pub fn from_code(c: u8) -> Option<Self> {
        use DisconnectReason::*;
        Some(match c {
            0 => Requested,
            1 => NetworkError,
            2 => ProtocolError,
            3 => UselessPeer,
            4 => TooManyPeers,
            5 => AlreadyConnected,
            6 => IncompatibleVersion,
            7 => InvalidIdentity,
            8 => Quitting,
            9 => UnexpectedIdentity,
            10 => SelfConnect,
            11 => ReadTimeout,
            0x10 => SubprotocolError,
            _ => return None,
        })
    }

    /// What geth sends: `rlp([]DiscReason{reason})`. `DiscReason` is a byte, so Go encodes the
    /// slice as a one-byte string, which for a reason below 0x80 is the byte itself
    /// (`p2p/peer.go:316`, vector `disconnect_quit`).
    pub fn encode(self) -> Vec<u8> {
        vec![self.code()]
    }

    /// Accepts the one-byte form geth sends, `[reason]` and an integer (other clients), and an
    /// empty body (Requested). An unknown code is Requested, never a panic.
    pub fn decode(body: &[u8]) -> Self {
        let code = match body {
            [c] => Some(*c),
            _ => {
                let mut b = body;
                match alloy_rlp::Header::decode(&mut b) {
                    Ok(h) if h.list => u8::decode(&mut b).ok(),
                    Ok(_) => u8::decode(&mut &body[..]).ok(),
                    Err(_) => None,
                }
            }
        };
        code.and_then(Self::from_code).unwrap_or(Self::Requested)
    }
}

/// `rlp(code) ++ body`, with `body` snappy-compressed when `snappy` is set.
pub fn encode_frame(code: u64, body: &[u8], snappy: bool) -> Result<bytes::Bytes, NetError> {
    let mut out = Vec::with_capacity(body.len() + 12);
    code.encode(&mut out);
    if snappy {
        out.extend_from_slice(&snap::raw::Encoder::new().compress_vec(body)?);
    } else {
        out.extend_from_slice(body);
    }
    Ok(out.into())
}

/// Inverse of [`encode_frame`]. `limit(code)` is the cap on the decompressed body of that code;
/// it is checked against the snappy header before any allocation, so a 16 MiB frame cannot make
/// us allocate more than the cap (`p2p/rlpx/rlpx.go:146-157`).
pub fn decode_frame(
    raw: &[u8],
    snappy: bool,
    limit: impl Fn(u64) -> usize,
) -> Result<(u64, Vec<u8>), NetError> {
    let mut b = raw;
    let code = u64::decode(&mut b)?;
    let max = limit(code);
    let len = if snappy {
        snap::raw::decompress_len(b)?
    } else {
        b.len()
    };
    if len > max {
        return Err(NetError::TooLarge { code, len, max });
    }
    let body = if snappy {
        snap::raw::Decoder::new().decompress_vec(b)?
    } else {
        b.to_vec()
    };
    Ok((code, body))
}

/// The trailing `pq-capable` Hello element (`docs/pq/hybrid-kem.md` section 5). Peers that do not
/// know it ignore every element after `id` (geth `p2p/peer.go`).
#[cfg(feature = "rlpx-pq")]
mod pq_hello {
    use alloy_rlp::{Buf, Decodable, Header};

    pub fn with_capable(enc: Vec<u8>) -> Vec<u8> {
        let mut b = &enc[..];
        let Ok(h) = Header::decode(&mut b) else {
            return enc;
        };
        let mut out = Vec::with_capacity(enc.len() + 1);
        Header {
            list: true,
            payload_length: h.payload_length + 1,
        }
        .encode(&mut out);
        out.extend_from_slice(b);
        out.push(1);
        out
    }

    /// True when the element after `id` is an integer >= 1.
    pub fn capable(body: &[u8]) -> bool {
        let mut b = body;
        let Ok(h) = Header::decode(&mut b) else {
            return false;
        };
        if !h.list || b.len() < h.payload_length {
            return false;
        }
        let p = &mut &b[..h.payload_length];
        for _ in 0..5 {
            match Header::decode(p) {
                Ok(h) if p.len() >= h.payload_length => p.advance(h.payload_length),
                _ => return false,
            }
        }
        u64::decode(p).is_ok_and(|v| v >= 1)
    }
}

/// What we put in our Hello.
#[derive(Debug, Clone)]
pub struct LocalHello {
    pub name: String,
    pub caps: Vec<Cap>,
}

/// A Hello-negotiated session. `send`/`recv` take eth-relative message codes; the base
/// protocol (Ping, Pong, Disconnect) is handled here.
pub struct Conn<Io> {
    io: ECIESStream<Io>,
    snappy: bool,
    pub remote: PeerId,
    pub hello: Hello,
    /// The shared eth version: 100 or 101.
    pub eth_version: u64,
    /// Whether the session runs on the BEP-708 v5 (hybrid) key schedule. Always false in a build
    /// without the `rlpx-pq` feature.
    pub pq: bool,
    /// The other shared capabilities and their first eth-relative code.
    pub subs: Vec<(Sub, u64)>,
    /// When the last frame of any kind (base or eth) arrived.
    last_rx: Instant,
    /// Pong frames received: a ping is answered only when this count moves.
    pongs: u64,
    /// Traffic counters; set by the peer set after the handshake.
    meter: Option<std::sync::Arc<crate::peers::meter::Meter>>,
}

impl<Io: AsyncRead + AsyncWrite + Unpin> Conn<Io> {
    /// Dial side: ECIES handshake to `remote`, then Hello. Bound it with a timeout.
    pub async fn connect(
        io: Io,
        key: SecretKey,
        remote: PeerId,
        local: &LocalHello,
    ) -> Result<Self, NetError> {
        #[cfg(feature = "rlpx-pq")]
        return Self::connect_pq(io, key, remote, local, PqOpts::new(pq_mode())).await;
        #[cfg(not(feature = "rlpx-pq"))]
        {
            let stream = ECIESStream::connect(io, key, remote).await?;
            Self::hello(stream, &key, local, false, None).await
        }
    }

    /// [`Conn::connect`] with explicit BEP-708 options, for a caller that knows the peer's ENR
    /// `pqkex` or that the last attempt was v5 (`rlpx-pq` builds).
    #[cfg(feature = "rlpx-pq")]
    pub async fn connect_pq(
        io: Io,
        key: SecretKey,
        remote: PeerId,
        local: &LocalHello,
        opts: PqOpts,
    ) -> Result<Self, NetError> {
        let armed = Armed::failed();
        let stream = ECIESStream::connect(io, key, remote, opts).await?;
        armed.disarm();
        Self::hello_counted(stream, &key, local, opts).await
    }

    /// Listen side: ECIES handshake from an unknown dialer, then Hello. Bound it with a timeout.
    pub async fn accept(io: Io, key: SecretKey, local: &LocalHello) -> Result<Self, NetError> {
        #[cfg(feature = "rlpx-pq")]
        return Self::accept_pq(io, key, local, PqOpts::new(pq_mode())).await;
        #[cfg(not(feature = "rlpx-pq"))]
        {
            let stream = ECIESStream::incoming(io, key).await?;
            Self::hello(stream, &key, local, false, None).await
        }
    }

    /// [`Conn::accept`] with explicit BEP-708 options (`rlpx-pq` builds).
    #[cfg(feature = "rlpx-pq")]
    pub async fn accept_pq(
        io: Io,
        key: SecretKey,
        local: &LocalHello,
        opts: PqOpts,
    ) -> Result<Self, NetError> {
        let armed = Armed::failed();
        let stream = ECIESStream::incoming(io, key, opts).await?;
        armed.disarm();
        Self::hello_counted(stream, &key, local, opts).await
    }

    /// [`Conn::hello`] that counts a failed or abandoned Hello exchange (`p2p/rlpx/hello/failed`).
    #[cfg(feature = "rlpx-pq")]
    async fn hello_counted(
        stream: ECIESStream<Io>,
        key: &SecretKey,
        local: &LocalHello,
        opts: PqOpts,
    ) -> Result<Self, NetError> {
        let armed = Armed::hello();
        let conn =
            Self::hello(stream, key, local, opts.mode != PqMode::Off, opts.enr_pqkex).await?;
        armed.disarm();
        Ok(conn)
    }

    async fn hello(
        mut io: ECIESStream<Io>,
        key: &SecretKey,
        local: &LocalHello,
        pq_on: bool,
        enr_pqkex: Option<u64>,
    ) -> Result<Self, NetError> {
        let _ = (pq_on, enr_pqkex);
        let remote = io.remote_id();
        let ours = Hello {
            version: P2P_VERSION,
            name: local.name.clone(),
            caps: local.caps.clone(),
            port: 0,
            id: peer_id(key),
        };
        #[allow(unused_mut)]
        let mut hello_body = alloy_rlp::encode(&ours);
        #[cfg(feature = "rlpx-pq")]
        if pq_on {
            hello_body = pq_hello::with_capable(hello_body);
        }
        io.send(encode_frame(HELLO, &hello_body, false)?).await?;
        let raw = io.next().await.ok_or(NetError::Closed)??;
        let (code, body) = decode_frame(&raw, false, |_| BASE_MAX)?;
        match code {
            HELLO => {}
            DISCONNECT => return Err(NetError::Disconnect(DisconnectReason::decode(&body))),
            _ => return Err(NetError::Protocol("first message is not Hello")),
        }
        let hello = Hello::decode(&mut &body[..])?;
        if hello.id != remote {
            return Err(NetError::Rejected(DisconnectReason::UnexpectedIdentity));
        }
        let eth_version = shared_eth(&local.caps, &hello.caps)
            .ok_or_else(|| NetError::NoSharedEth(hello.caps.clone()))?;
        if !profile_matches(&local.caps, &hello.caps) {
            return Err(NetError::Rejected(DisconnectReason::UselessPeer));
        }
        #[cfg(not(feature = "rlpx-pq"))]
        let pq = false;
        #[cfg(feature = "rlpx-pq")]
        let pq = {
            let pq = io.is_pq();
            // BEP-708 section 6.3, stage 0: a v4 session with a peer that says it speaks v5 is
            // counted and logged, not dropped.
            let both = pq_on && pq_hello::capable(&body);
            if pq_on && crate::ecies_pq::kem::downgrade_event(pq, enr_pqkex, both) {
                crate::ecies_pq::kem::counters::DOWNGRADE
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tracing::warn!(peer = %remote, "rlpx-pq: v4 session with a peer that offers v5");
            }
            pq
        };
        Ok(Self {
            pq,
            io,
            snappy: hello.version >= P2P_VERSION,
            remote,
            subs: shared_subs(&local.caps, &hello.caps),
            hello,
            eth_version,
            meter: None,
            last_rx: Instant::now(),
            pongs: 0,
        })
    }

    async fn send_base(&mut self, code: u64, body: &[u8]) -> Result<(), NetError> {
        let frame = encode_frame(code, body, self.snappy)?;
        let len = frame.len();
        self.io.send(frame).await?;
        if let Some(m) = &self.meter {
            m.tx(
                crate::peers::meter::protocol_of(code, BASE_LEN, &self.subs),
                len,
            );
        }
        Ok(())
    }

    /// Send a base-protocol Ping; the answer shows up as a change of [`Conn::pongs`].
    pub async fn ping(&mut self) -> Result<(), NetError> {
        self.send_base(PING, &[alloy_rlp::EMPTY_LIST_CODE]).await
    }

    /// When the last frame of any kind arrived, Ping and Pong included.
    pub fn last_rx(&self) -> Instant {
        self.last_rx
    }

    /// Pong frames received so far. Other traffic never counts as a Pong.
    pub fn pongs(&self) -> u64 {
        self.pongs
    }

    /// Send an eth message; `code` is eth-relative.
    pub async fn send(&mut self, code: u64, body: &[u8]) -> Result<(), NetError> {
        self.send_base(BASE_LEN + code, body).await
    }

    /// Next eth message as `(eth-relative code, body)`. Ping is answered, Pong is skipped,
    /// Disconnect is an error. Codes 4 to 15 are reserved and a protocol error.
    pub async fn recv(&mut self) -> Result<(u64, Vec<u8>), NetError> {
        loop {
            let raw = self.io.next().await.ok_or(NetError::Closed)??;
            self.last_rx = Instant::now();
            let (code, body) =
                decode_frame(&raw, self.snappy, |c| match c.checked_sub(BASE_LEN) {
                    Some(eth_code) => eth::codes::max_size_for(self.eth_version, eth_code),
                    None => BASE_MAX,
                })?;
            if let Some(m) = &self.meter {
                m.rx(
                    crate::peers::meter::protocol_of(code, BASE_LEN, &self.subs),
                    raw.len(),
                );
            }
            match code {
                DISCONNECT => return Err(NetError::Disconnect(DisconnectReason::decode(&body))),
                PING => self.send_base(PONG, &[alloy_rlp::EMPTY_LIST_CODE]).await?,
                PONG => self.pongs = self.pongs.wrapping_add(1),
                HELLO => return Err(NetError::Protocol("second Hello")),
                c if c >= BASE_LEN => return Ok((c - BASE_LEN, body)),
                c => return Err(NetError::BadCode(c)),
            }
        }
    }

    /// Count this session's traffic into `m` from now on.
    pub fn set_meter(&mut self, m: std::sync::Arc<crate::peers::meter::Meter>) {
        self.meter = Some(m);
    }

    /// Best effort: the caller bounds it with a timeout.
    pub async fn disconnect(&mut self, reason: DisconnectReason) -> Result<(), NetError> {
        self.send_base(DISCONNECT, &reason.encode()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `--rlpx.pq`: off always passes; anything else is refused on chains 50 and 51, and in a
    /// build without the `rlpx-pq` feature elsewhere. Nothing turns it on by itself.
    #[test]
    fn rlpx_pq_flag_rules() {
        assert_eq!(PqMode::parse("strict"), Some(PqMode::Strict));
        assert_eq!(PqMode::parse("yes"), None);
        assert_eq!(validate_pq(PqMode::Off, 50), Ok(()));
        for chain in [50, 51] {
            assert!(validate_pq(PqMode::On, chain).is_err());
        }
        // Allowlist: every built-in network except 551, 2040 and QNet 5051 refuses, whatever its id.
        use xone_chainspec::{EthereumNetwork, Network};
        let mut ids: Vec<u64> = Network::ALL.iter().map(|n| n.spec().chain_id).collect();
        ids.extend(EthereumNetwork::ALL.iter().map(|n| n.chain_id()));
        // Ephemery (built in, id moves with each reset): an old, the current and a later iteration.
        ids.extend([39_438_000, 39_438_167, 39_438_300]);
        for id in ids {
            let allowed = matches!(id, 551 | 2040 | 5051);
            assert_eq!(
                validate_pq(PqMode::On, id).is_ok(),
                allowed && cfg!(feature = "rlpx-pq"),
                "chain {id}"
            );
        }
        assert_eq!(
            validate_pq(PqMode::On, 551).is_ok(),
            cfg!(feature = "rlpx-pq")
        );
        assert_eq!(
            validate_pq(PqMode::On, 987_654).is_ok(),
            cfg!(feature = "rlpx-pq")
        );
        assert_eq!(pq_mode(), PqMode::Off);
        assert!(!pq_hybrid_enabled());
    }

    /// Pins the advertised eth list and the XDPoSChain `main` interop: that client
    /// offers XDC 166/165/164/100 and no 101, so the shared version is 100. xOne offers no
    /// 164-166; see docs/ops/xdc-eth-versions.md.
    #[test]
    fn default_eth_caps_and_xdpos_main_fallback_to_100() {
        let ours: Vec<Cap> = crate::eth::default_versions()
            .into_iter()
            .map(Cap::eth)
            .collect();
        let v: Vec<u64> = ours.iter().map(|c| c.version).collect();
        assert_eq!(v, [101, 100, 72, 71, 70, 69, 68, 67, 66]);
        let main: Vec<Cap> = [166, 165, 164, 100].map(Cap::eth).into();
        assert_eq!(shared_eth(&ours, &main), Some(100));
        let old: Vec<Cap> = [101, 100].map(Cap::eth).into();
        assert_eq!(shared_eth(&ours, &old), Some(101));
    }

    #[test]
    fn disconnect_reason_round_trips_and_tolerates_shapes() {
        for c in (0..=11).chain([0x10]) {
            let r = DisconnectReason::from_code(c).unwrap();
            assert_eq!(r.code(), c);
            assert_eq!(DisconnectReason::decode(&r.encode()), r);
        }
        assert_eq!(DisconnectReason::from_code(12), None);
        // bare integer, empty body and garbage never panic
        assert_eq!(
            DisconnectReason::decode(&[0xc1, 0x08]),
            DisconnectReason::Quitting
        );
        assert_eq!(
            DisconnectReason::decode(&[0xc1, 0x80]),
            DisconnectReason::Requested
        );
        assert_eq!(
            DisconnectReason::decode(&[0x80]),
            DisconnectReason::Requested
        );
        assert_eq!(DisconnectReason::decode(&[]), DisconnectReason::Requested);
        assert_eq!(
            DisconnectReason::decode(&[0xff; 9]),
            DisconnectReason::Requested
        );
        assert_eq!(DisconnectReason::Requested.encode(), [0x00]);
    }

    #[test]
    fn frame_round_trip_and_cap_before_allocation() {
        for snappy in [false, true] {
            let f = encode_frame(0x13, b"hello", snappy).unwrap();
            assert_eq!(
                decode_frame(&f, snappy, |_| 5).unwrap(),
                (0x13, b"hello".to_vec())
            );
            assert!(matches!(
                decode_frame(&f, snappy, |_| 4),
                Err(NetError::TooLarge { len: 5, max: 4, .. })
            ));
        }
        // A snappy header that claims 1 GiB is refused without decompressing.
        let mut bomb = vec![0x01];
        bomb.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x04, 0x00]);
        assert!(matches!(
            decode_frame(&bomb, true, |_| 1024),
            Err(NetError::TooLarge { .. })
        ));
        assert!(decode_frame(&[0x81, 0x00], false, |_| 1).is_err()); // non-canonical code
    }

    #[test]
    fn hello_ignores_trailing_fields_and_matching_picks_highest() {
        let h = Hello {
            version: 5,
            name: "x".into(),
            caps: vec![Cap::eth(101), Cap::eth(100)],
            port: 0,
            id: B512::repeat_byte(7),
        };
        let mut payload = alloy_rlp::encode(&h);
        // append one extra list element and fix the list header (`0xf8 len`: the payload is over 55 bytes)
        payload.push(0x05);
        assert_eq!(payload[0], 0xf8);
        payload[1] += 1;
        assert_eq!(Hello::decode(&mut &payload[..]).unwrap(), h);
        assert_eq!(
            shared_eth(&h.caps, &[Cap::eth(100), Cap::eth(63)]),
            Some(100)
        );
        assert_eq!(
            shared_eth(&h.caps, &[Cap::eth(101), Cap::eth(100)]),
            Some(101)
        );
        // a Hive tester that only offers eth/72 must still match.
        let ours = [Cap::eth(101), Cap::eth(100), Cap::eth(72), Cap::eth(68)];
        assert_eq!(shared_eth(&ours, &[Cap::eth(72)]), Some(72));
        assert_eq!(
            shared_eth(&ours, &[Cap::eth(101), Cap::eth(100)]),
            Some(101)
        );
        assert_eq!(crate::eth::framing(72), crate::eth::Framing::RequestId);
        assert_eq!(crate::eth::framing(66), crate::eth::Framing::RequestId);
        assert_eq!(crate::eth::framing(100), crate::eth::Framing::Bare);
        assert_eq!(shared_eth(&h.caps, &[Cap::eth(63)]), None);
    }

    /// the default build never enables a hybrid handshake, and an unknown `xpq` capability from a
    /// peer changes nothing about what is negotiated.
    #[test]
    fn hybrid_handshake_is_off_and_xpq_is_just_an_unknown_cap() {
        let local = [Cap::eth(101), Cap::eth(100), Sub::Snap.cap()];
        let plain = [Cap::eth(100), Sub::Snap.cap()];
        let xpq = Cap {
            name: "xpq".into(),
            version: 1,
        };
        let with = [Cap::eth(100), Sub::Snap.cap(), xpq];
        assert_eq!(shared_eth(&local, &with), shared_eth(&local, &plain));
        assert_eq!(shared_subs(&local, &with), shared_subs(&local, &plain));
        assert!(!pq_hybrid_enabled());
    }

    /// `xprof`: equal tags or none on both sides match; a different tag, or a tag on one side
    /// only, does not. It never takes a message code.
    #[test]
    fn profile_tag_must_match_and_takes_no_codes() {
        let base = [Cap::eth(100), Sub::Snap.cap()];
        let with = |t: u32| {
            let mut c = base.to_vec();
            c.push(profile_cap(t));
            c
        };
        assert!(profile_matches(&base, &base));
        assert!(profile_matches(&with(7), &with(7)));
        assert!(!profile_matches(&with(7), &with(8)));
        assert!(!profile_matches(&with(7), &base));
        assert!(!profile_matches(&base, &with(7)));
        assert_eq!(shared_subs(&with(7), &with(7)), shared_subs(&base, &base));
        assert_eq!(shared_eth(&with(7), &base), shared_eth(&base, &base));
    }

    #[test]
    fn subs_follow_eth_in_name_order() {
        let ours = [Cap::eth(101), Sub::Snap.cap(), Sub::Xpre.cap()];
        // geth: snap at 16 + 229, nothing else
        let geth = [Cap::eth(101), Cap::eth(100), Sub::Snap.cap()];
        assert_eq!(shared_subs(&ours, &geth), vec![(Sub::Snap, 229)]);
        assert_eq!(
            shared_subs(&ours, &ours),
            vec![(Sub::Snap, 229), (Sub::Xpre, 237)]
        );
        // a peer with xpre and no snap puts xpre right after eth
        assert_eq!(
            shared_subs(&ours, &[Cap::eth(101), Sub::Xpre.cap()]),
            vec![(Sub::Xpre, 229)]
        );
        assert!(shared_subs(&[Cap::eth(101)], &ours).is_empty());
        // an older xOne node that still offers xpre/2 and xpre/1 shares xpre/1, and eth
        // and snap keep their codes
        let older = [
            Cap::eth(101),
            Cap::eth(100),
            Sub::Snap.cap(),
            Cap {
                name: "xpre".into(),
                version: 2,
            },
            Sub::Xpre.cap(),
        ];
        assert_eq!(
            shared_subs(&ours, &older),
            vec![(Sub::Snap, 229), (Sub::Xpre, 237)]
        );
        assert_eq!(shared_eth(&ours, &older), Some(101));
        // and one that offers only xpre/2 shares no xpre at all
        let v2_only = [
            Cap::eth(101),
            Sub::Snap.cap(),
            Cap {
                name: "xpre".into(),
                version: 2,
            },
        ];
        assert_eq!(shared_subs(&ours, &v2_only), vec![(Sub::Snap, 229)]);
        // a peer that still offers les/2 (no longer ours) shares snap at 229
        let with_les = [
            Cap::eth(101),
            Cap {
                name: "les".into(),
                version: 2,
            },
            Sub::Snap.cap(),
            Sub::Xpre.cap(),
        ];
        assert_eq!(
            shared_subs(&ours, &with_les),
            vec![(Sub::Snap, 229), (Sub::Xpre, 237)]
        );
    }

    #[test]
    fn hive_snap2_negotiates_ten_codes() {
        let ours = [Cap::eth(72), Sub::Snap2.cap(), Sub::Snap.cap()];
        let theirs = [Cap::eth(72), Sub::Snap2.cap()];
        assert_eq!(shared_subs(&ours, &theirs), vec![(Sub::Snap2, 22)]);
    }
}
