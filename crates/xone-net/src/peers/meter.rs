//! Peer traffic and connection lifecycle counters (after geth `p2p/metrics.go`).
//!
//! Every label set is fixed and small: protocol, handshake outcome, disconnect reason and
//! side, queue. Peer identities are never labels, so churn does not grow the series.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::rlpx::{DisconnectReason, Sub};

/// Traffic is counted per protocol: the base protocol, eth and each sub-protocol.
pub const PROTOCOLS: [&str; 4] = ["p2p", "eth", "snap", "xpre"];

/// Handshake outcomes; `busy` is overload (no handshake slot), the rest are per-cause failures.
pub const HANDSHAKES: [&str; 6] = ["ok", "busy", "timeout", "rejected", "protocol", "network"];

/// Disconnect reasons in code order (`p2p/peer_error.go:60-72`).
const REASONS: [DisconnectReason; 13] = [
    DisconnectReason::Requested,
    DisconnectReason::NetworkError,
    DisconnectReason::ProtocolError,
    DisconnectReason::UselessPeer,
    DisconnectReason::TooManyPeers,
    DisconnectReason::AlreadyConnected,
    DisconnectReason::IncompatibleVersion,
    DisconnectReason::InvalidIdentity,
    DisconnectReason::Quitting,
    DisconnectReason::UnexpectedIdentity,
    DisconnectReason::SelfConnect,
    DisconnectReason::ReadTimeout,
    DisconnectReason::SubprotocolError,
];

/// Remote client families; any other Hello name is `other`, so the label set stays fixed.
pub const CLIENTS: [&str; 8] = [
    "geth",
    "xdc",
    "erigon",
    "reth",
    "nethermind",
    "besu",
    "xone",
    "other",
];

/// The [`CLIENTS`] slot of a Hello client name (case-insensitive substring of its first 64
/// characters; first match wins, so `XDC` and `xone` names are not taken for `geth`).
pub fn client_family(name: &str) -> usize {
    let n = name.chars().take(64).collect::<String>().to_lowercase();
    [
        "xdc",
        "xone",
        "erigon",
        "reth",
        "nethermind",
        "besu",
        "geth",
    ]
    .iter()
    .find(|f| n.contains(*f))
    .and_then(|f| CLIENTS.iter().position(|c| c == f))
    .unwrap_or(CLIENTS.len() - 1)
}

/// Which side ended the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Local,
    Remote,
}

impl Side {
    fn index(self) -> usize {
        match self {
            Side::Local => 0,
            Side::Remote => 1,
        }
    }
}

#[derive(Default)]
struct Dir {
    bytes: [AtomicU64; PROTOCOLS.len()],
    msgs: [AtomicU64; PROTOCOLS.len()],
}

/// The shared counters of one [`super::Peers`].
#[derive(Default)]
pub struct Meter {
    ingress: Dir,
    egress: Dir,
    handshakes: [AtomicU64; 6],
    disconnects: [[[AtomicU64; 13]; 2]; CLIENTS.len()],
    /// Messages dropped because a peer's outbound queue was full.
    out_queue_full: AtomicU64,
    /// Inbound messages the per-peer queue shed or refused.
    in_queue_full: AtomicU64,
    /// The configured inbound handshake pool (`--maxpendpeers`).
    max_handshakes: u64,
}

/// A copy of the counters with their labels, for the metrics endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MeterSnapshot {
    /// (protocol, ingress bytes, ingress messages, egress bytes, egress messages)
    pub traffic: Vec<(&'static str, u64, u64, u64, u64)>,
    /// (outcome, count)
    pub handshakes: Vec<(&'static str, u64)>,
    /// (reason, side "local"/"remote", client family, count); only series seen at least once.
    pub disconnects: Vec<(&'static str, &'static str, &'static str, u64)>,
    pub out_queue_full: u64,
    pub in_queue_full: u64,
    /// Inbound handshakes allowed at once (`--maxpendpeers`); a gauge.
    pub max_handshakes: u64,
    /// Inbound handshakes in progress when the snapshot was taken; a gauge.
    pub pending_handshakes: u64,
}

pub fn reason_label(r: DisconnectReason) -> &'static str {
    match r {
        DisconnectReason::Requested => "requested",
        DisconnectReason::NetworkError => "network_error",
        DisconnectReason::ProtocolError => "protocol_error",
        DisconnectReason::UselessPeer => "useless_peer",
        DisconnectReason::TooManyPeers => "too_many_peers",
        DisconnectReason::AlreadyConnected => "already_connected",
        DisconnectReason::IncompatibleVersion => "incompatible_version",
        DisconnectReason::InvalidIdentity => "invalid_identity",
        DisconnectReason::Quitting => "quitting",
        DisconnectReason::UnexpectedIdentity => "unexpected_identity",
        DisconnectReason::SelfConnect => "self_connect",
        DisconnectReason::ReadTimeout => "read_timeout",
        DisconnectReason::SubprotocolError => "subprotocol_error",
    }
}

/// The protocol slot of an absolute message code on a session with `subs`.
pub(crate) fn protocol_of(code: u64, base_len: u64, subs: &[(Sub, u64)]) -> usize {
    let Some(c) = code.checked_sub(base_len) else {
        return 0;
    };
    for (s, first) in subs {
        if (*first..first + s.codes()).contains(&c) {
            return match s {
                Sub::Snap | Sub::Snap2 => 2,
                Sub::Xpre => 3,
            };
        }
    }
    1
}

impl Meter {
    /// Counters for a peer set whose inbound handshake pool holds `max_handshakes`.
    pub fn new(max_handshakes: usize) -> Self {
        Self {
            max_handshakes: u64::try_from(max_handshakes).unwrap_or(u64::MAX),
            ..Self::default()
        }
    }

    pub(crate) fn rx(&self, proto: usize, bytes: usize) {
        self.ingress.bytes[proto].fetch_add(u64::try_from(bytes).unwrap_or(u64::MAX), Relaxed);
        self.ingress.msgs[proto].fetch_add(1, Relaxed);
    }

    pub(crate) fn tx(&self, proto: usize, bytes: usize) {
        self.egress.bytes[proto].fetch_add(u64::try_from(bytes).unwrap_or(u64::MAX), Relaxed);
        self.egress.msgs[proto].fetch_add(1, Relaxed);
    }

    pub(crate) fn handshake(&self, outcome: &str) {
        if let Some(i) = HANDSHAKES.iter().position(|h| *h == outcome) {
            self.handshakes[i].fetch_add(1, Relaxed);
        }
    }

    pub(crate) fn disconnect(&self, r: DisconnectReason, side: Side, client: &str) {
        if let Some(i) = REASONS.iter().position(|x| *x == r) {
            self.disconnects[client_family(client)][side.index()][i].fetch_add(1, Relaxed);
        }
    }

    pub(crate) fn out_full(&self) {
        self.out_queue_full.fetch_add(1, Relaxed);
    }

    pub(crate) fn in_full(&self) {
        self.in_queue_full.fetch_add(1, Relaxed);
    }

    pub fn snapshot(&self) -> MeterSnapshot {
        let l = |a: &AtomicU64| a.load(Relaxed);
        let mut disconnects = Vec::new();
        for (c, client) in CLIENTS.iter().enumerate() {
            for (side, name) in [(Side::Local, "local"), (Side::Remote, "remote")] {
                for (i, r) in REASONS.iter().enumerate() {
                    let n = l(&self.disconnects[c][side.index()][i]);
                    if n > 0 {
                        disconnects.push((reason_label(*r), name, *client, n));
                    }
                }
            }
        }
        MeterSnapshot {
            traffic: PROTOCOLS
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    (
                        *p,
                        l(&self.ingress.bytes[i]),
                        l(&self.ingress.msgs[i]),
                        l(&self.egress.bytes[i]),
                        l(&self.egress.msgs[i]),
                    )
                })
                .collect(),
            handshakes: HANDSHAKES
                .iter()
                .enumerate()
                .map(|(i, h)| (*h, l(&self.handshakes[i])))
                .collect(),
            disconnects,
            out_queue_full: l(&self.out_queue_full),
            in_queue_full: l(&self.in_queue_full),
            max_handshakes: self.max_handshakes,
            pending_handshakes: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_map_to_fixed_protocols() {
        let subs = [(Sub::Snap, 17), (Sub::Xpre, 25)];
        assert_eq!(protocol_of(2, 16, &subs), 0);
        assert_eq!(protocol_of(16, 16, &subs), 1);
        assert_eq!(protocol_of(16 + 16, 16, &subs), 1);
        assert_eq!(protocol_of(16 + 17, 16, &subs), 2);
        assert_eq!(protocol_of(16 + 24, 16, &subs), 2);
        assert_eq!(protocol_of(16 + 25, 16, &subs), 3);
        assert_eq!(protocol_of(16 + 27, 16, &[]), 1);
    }

    #[test]
    fn every_protocol_has_traffic_counters() {
        let meter = Meter::default();
        for i in 0..PROTOCOLS.len() {
            meter.rx(i, 1);
            meter.tx(i, 2);
        }
        let snap = meter.snapshot();
        assert_eq!(snap.traffic.len(), PROTOCOLS.len());
        assert_eq!(snap.traffic[3].0, "xpre");
    }

    #[test]
    fn client_names_fold_into_the_fixed_set() {
        let at = |n: &str| CLIENTS[client_family(n)];
        assert_eq!(at("Geth/v1.13.5-stable/linux-amd64/go1.21"), "geth");
        assert_eq!(at("XDC/v2.6.8-stable/linux-amd64/go1.22"), "xdc");
        assert_eq!(at("xone/0.1.0/linux/rust1.80"), "xone");
        assert_eq!(at("Nethermind/v1.25/linux"), "nethermind");
        assert_eq!(at("reth/v1.0.0"), "reth");
        for hostile in ["", "\"} evil{a=\"", "\u{0}\n", &"x".repeat(100_000)] {
            assert_eq!(at(hostile), "other");
        }
        let m = Meter::default();
        m.disconnect(DisconnectReason::Quitting, Side::Remote, "Besu/v24");
        m.disconnect(DisconnectReason::Quitting, Side::Remote, "weird\"client");
        assert_eq!(
            m.snapshot().disconnects,
            vec![
                ("quitting", "remote", "besu", 1),
                ("quitting", "remote", "other", 1)
            ]
        );
    }

    #[test]
    fn reasons_cover_every_code() {
        for (i, r) in REASONS.iter().enumerate() {
            assert_eq!(DisconnectReason::from_code(r.code()), Some(*r), "{i}");
        }
    }
}
