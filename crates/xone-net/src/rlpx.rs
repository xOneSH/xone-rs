//! RLPx session over `reth-ecies` (unmodified): the p2p Hello, capability matching, snappy,
//! Ping/Pong, Disconnect, and the message frame codec (`rlp(code) ++ snappy(body)`).
//! geth-XDC: `p2p/peer.go:41-70` (constants, Hello), `p2p/transport.go:39,130-160`
//! (handshake timeout, snappy from p2p version 5), `p2p/rlpx/rlpx.go:146-160` (decompressed
//! size check before allocation), `p2p/peer_error.go:60-75` (disconnect reasons).

use alloy_primitives::B512;
use alloy_rlp::{Decodable, Encodable, RlpDecodable, RlpEncodable};
use futures::{SinkExt, StreamExt};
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
    reth_network_peers::pk2id(&PublicKey::from_secret_key_global(key))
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
    /// les/2, official length 22 (`les/protocol.go`). xOne serves GetProofsV2 / ProofsV2.
    Les,
    /// snap/1, 8 messages (`eth/protocols/snap/protocol.go:45`).
    Snap,
    /// snap/2 (EIP-8189), 10 messages: snap/1 plus GetAccessLists / AccessLists.
    Snap2,
    /// xpre/1, xOne's preimage extension (`spec/snap/preimages.md`): 2 messages. Not in geth;
    /// a peer that does not offer it never sees its codes.
    Xpre,
    /// xpre/2: xpre/1 plus GetBlockWitnessHashes / BlockWitnessHashes. 4 messages.
    Xpre2,
}

impl Sub {
    /// In name order, which is the order of their codes.
    pub const ALL: [Sub; 2] = [Sub::Snap, Sub::Xpre];
    /// Subprotocols in capability name order, including les/2 (not in [`Sub::ALL`] by default).
    pub const NAMED: [Sub; 3] = [Sub::Les, Sub::Snap, Sub::Xpre];

    pub fn cap(self) -> Cap {
        let name = match self {
            Sub::Les => "les",
            Sub::Snap | Sub::Snap2 => "snap",
            Sub::Xpre | Sub::Xpre2 => "xpre",
        };
        Cap {
            name: name.into(),
            version: match self {
                Sub::Xpre2 | Sub::Les | Sub::Snap2 => 2,
                _ => 1,
            },
        }
    }

    /// Capabilities advertised for this subprotocol (highest version first).
    pub fn offer(self) -> Vec<Cap> {
        match self {
            Sub::Xpre => vec![Sub::Xpre2.cap(), self.cap()],
            Sub::Xpre2 => vec![self.cap(), Sub::Xpre.cap()],
            Sub::Snap2 => vec![self.cap(), Sub::Snap.cap()],
            // snap/1 only by default: two xOne nodes must keep snap/1 so GetTrieNodes
            // healing still works. Hive / Ethereum testers opt in via Config.offer_snap2.
            _ => vec![self.cap()],
        }
    }

    pub fn is_xpre(self) -> bool {
        matches!(self, Sub::Xpre | Sub::Xpre2)
    }

    /// Number of message codes.
    pub fn codes(self) -> u64 {
        match self {
            Sub::Les => 22,
            Sub::Snap => 8,
            Sub::Snap2 => 10,
            Sub::Xpre => 2,
            Sub::Xpre2 => 4,
        }
    }

    /// Even codes are requests, odd codes their answers (snap/1 and xpre/1 alike).
    pub fn is_request(self, code: u64) -> bool {
        match self {
            // GetProofsV2 is 0x0f (odd); the snap/xpre convention does not apply.
            Sub::Les => code == 0x0f,
            _ => code.is_multiple_of(2),
        }
    }
}

/// The eth-relative first code of each capability both sides offer, after the eth codes.
/// Hybrid PQ handshake groundwork: the Hello capability that would announce hybrid key establishment
/// (secp256k1 ECDH AND ML-KEM-768, `docs/pq/hybrid-kem.md`). Not advertised by this build on any
/// network, and the session key is always today's ECIES one.
pub const PQ_HYBRID_CAP: &str = "xpq";

/// The activation rule of this build for [`PQ_HYBRID_CAP`]: off. Turning it on is the Apothem
/// plan of the PQ hard fork, not a flag an operator can set.
pub const fn pq_hybrid_enabled() -> bool {
    false
}

/// Whether a session would use the hybrid key: only when the build enables it and both Hellos
/// carry the capability. A peer that sends it to this build gets today's handshake.
pub fn pq_hybrid_negotiated(local: &[Cap], remote: &[Cap]) -> bool {
    let has = |caps: &[Cap]| caps.iter().any(|c| c.name == PQ_HYBRID_CAP);
    pq_hybrid_enabled() && has(local) && has(remote)
}

pub fn shared_subs(local: &[Cap], remote: &[Cap]) -> Vec<(Sub, u64)> {
    let mut base = eth::codes::message_count(shared_eth(local, remote).unwrap_or(101));
    let mut out = Vec::new();
    for s in Sub::NAMED {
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
        if s == Sub::Xpre {
            let v2 = Sub::Xpre2.cap();
            let v1 = Sub::Xpre.cap();
            if local.contains(&v2) && remote.contains(&v2) {
                out.push((Sub::Xpre2, base));
                base += Sub::Xpre2.codes();
                continue;
            }
            if local.contains(&v1) && remote.contains(&v1) {
                out.push((Sub::Xpre, base));
                base += Sub::Xpre.codes();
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
        let stream = ECIESStream::connect(io, key, remote).await?;
        Self::hello(stream, &key, local).await
    }

    /// Listen side: ECIES handshake from an unknown dialer, then Hello. Bound it with a timeout.
    pub async fn accept(io: Io, key: SecretKey, local: &LocalHello) -> Result<Self, NetError> {
        let stream = ECIESStream::incoming(io, key).await?;
        Self::hello(stream, &key, local).await
    }

    async fn hello(
        mut io: ECIESStream<Io>,
        key: &SecretKey,
        local: &LocalHello,
    ) -> Result<Self, NetError> {
        let remote = io.remote_id();
        let ours = Hello {
            version: P2P_VERSION,
            name: local.name.clone(),
            caps: local.caps.clone(),
            port: 0,
            id: peer_id(key),
        };
        io.send(encode_frame(HELLO, &alloy_rlp::encode(&ours), false)?)
            .await?;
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
        Ok(Self {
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
                    Some(eth_code) => eth::codes::max_size(eth_code),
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

    /// a peer that advertises the hybrid capability still negotiates eth and the same
    /// sub-protocols as without it, and no hybrid session is used while the build disables it.
    #[test]
    fn pq_hybrid_capability_is_ignored_while_disabled() {
        let local = [Cap::eth(101), Cap::eth(100), Sub::Snap.cap()];
        let xpq = Cap {
            name: PQ_HYBRID_CAP.into(),
            version: 1,
        };
        let plain = [Cap::eth(100), Sub::Snap.cap()];
        let with = [Cap::eth(100), Sub::Snap.cap(), xpq.clone()];
        assert_eq!(shared_eth(&local, &with), shared_eth(&local, &plain));
        assert_eq!(shared_subs(&local, &with), shared_subs(&local, &plain));
        assert!(!pq_hybrid_enabled());
        assert!(!pq_hybrid_negotiated(&with, &with));
        let only = std::slice::from_ref(&xpq);
        assert!(!pq_hybrid_negotiated(only, only));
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
        let ours2 = [
            Cap::eth(101),
            Sub::Snap.cap(),
            Sub::Xpre2.cap(),
            Sub::Xpre.cap(),
        ];
        assert_eq!(
            shared_subs(&ours2, &ours2),
            vec![(Sub::Snap, 229), (Sub::Xpre2, 237)]
        );
        // a v1-only peer still negotiates xpre/1
        assert_eq!(
            shared_subs(&ours2, &ours),
            vec![(Sub::Snap, 229), (Sub::Xpre, 237)]
        );
        let with_les = [
            Cap::eth(101),
            Sub::Les.cap(),
            Sub::Snap.cap(),
            Sub::Xpre.cap(),
        ];
        assert_eq!(
            shared_subs(&with_les, &with_les),
            vec![(Sub::Les, 229), (Sub::Snap, 251), (Sub::Xpre, 259)]
        );
        // a peer without les keeps snap at 229
        assert_eq!(
            shared_subs(&with_les, &ours),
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
