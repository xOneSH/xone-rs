//! Static and trusted peers, and the admission rule. Trust is a connection preference only:
//! a trusted peer may take a slot from an ordinary peer and is not banned for a low score. It is
//! never exempt from decoding, size caps, queue bounds or the disconnect that follows an offence
//! (see `peers::Peers`; the xOne lesson: reth banned its own peer and became peerless).

use std::{collections::BTreeSet, net::IpAddr};

use crate::rlpx::{DisconnectReason, PeerId};

#[derive(Debug, Default, Clone)]
pub struct Trust {
    trusted: BTreeSet<PeerId>,
    statics: BTreeSet<PeerId>,
}

impl Trust {
    /// A peer we accept with preference.
    pub fn add_trusted(&mut self, id: PeerId) {
        self.trusted.insert(id);
    }

    /// A peer we also dial and redial; it is trusted as well.
    pub fn add_static(&mut self, id: PeerId) {
        self.statics.insert(id);
    }

    pub fn remove_trusted(&mut self, id: &PeerId) {
        self.trusted.remove(id);
    }

    pub fn remove_static(&mut self, id: &PeerId) {
        self.statics.remove(id);
    }

    pub fn remove(&mut self, id: &PeerId) {
        self.trusted.remove(id);
        self.statics.remove(id);
    }

    pub fn is_trusted(&self, id: &PeerId) -> bool {
        self.trusted.contains(id) || self.statics.contains(id)
    }

    pub fn is_static(&self, id: &PeerId) -> bool {
        self.statics.contains(id)
    }

    pub fn statics(&self) -> impl Iterator<Item = &PeerId> {
        self.statics.iter()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Accept,
    /// Accept, after disconnecting this ordinary peer to free its slot.
    AcceptEvicting(PeerId),
    Reject(DisconnectReason),
}

/// A connected peer as admission sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Connected {
    pub id: PeerId,
    pub trusted: bool,
    /// It dialled us.
    pub inbound: bool,
    /// Its remote IP, when known (#1585).
    pub addr: Option<IpAddr>,
}

/// Default of [`crate::peers::Config::max_inbound_per_prefix`] (#1585): ordinary inbound sessions
/// one public network prefix (IPv4 /24, IPv6 /48, the groups of discv4's subnet rule) may hold.
pub const MAX_INBOUND_PER_PREFIX: usize = 5;

/// Whether ordinary inbound sessions from the group of `ip` already hold `cap` slots, so another
/// inbound candidate from it is refused with `TooManyPeers` (#1585). The group is the prefix, or
/// the ASN when `map` covers the address (#2312, [`crate::asmap::group`]). A cap of 0 is off; a
/// loopback, private or link-local address has no group and is never counted.
pub fn prefix_full(
    connected: &[Connected],
    ip: IpAddr,
    cap: usize,
    map: Option<&crate::asmap::AsMap>,
) -> bool {
    group_full(connected, ip, cap, map, true)
}

/// #2334 `--p2p.outbound-per-group`: whether ordinary outbound sessions in the group of `ip` (its
/// ASN with a map, else its /24 or /48) already hold `cap` slots, so the node does not dial or
/// keep another one there. Static and trusted sessions are not counted and are never capped. 0 is
/// off; a loopback, private or link-local address has no group.
pub fn outbound_group_full(
    connected: &[Connected],
    ip: IpAddr,
    cap: usize,
    map: Option<&crate::asmap::AsMap>,
) -> bool {
    group_full(connected, ip, cap, map, false)
}

fn group_full(
    connected: &[Connected],
    ip: IpAddr,
    cap: usize,
    map: Option<&crate::asmap::AsMap>,
    inbound: bool,
) -> bool {
    if cap == 0 {
        return false;
    }
    let Some(g) = crate::asmap::group(map, ip) else {
        return false;
    };
    connected
        .iter()
        .filter(|c| c.inbound == inbound && !c.trusted)
        .filter(|c| c.addr.and_then(|a| crate::asmap::group(map, a)) == Some(g))
        .count()
        >= cap
}

/// The most ordinary inbound peers of `max_peers` with `dial_ratio` (geth `p2p/server.go`
/// `maxInboundConns`: `MaxPeers - MaxPeers/DialRatio`): the rest of the slots are kept for peers we
/// dial, so inbound peers alone can never fill the node (#476). A ratio of 0 reserves nothing.
pub fn max_inbound(max_peers: usize, dial_ratio: usize) -> usize {
    match dial_ratio {
        0 => max_peers,
        r => max_peers - max_peers / r,
    }
}

/// Decide on a candidate whose handshake has passed. `connected` is oldest first. Order:
/// duplicates, then bans (not for a trusted candidate), then the inbound share (an ordinary inbound
/// candidate is refused when ordinary inbound peers hold `max_inbound` slots; trusted peers neither
/// count against it nor are limited by it, but they still count against `max_peers`), then slots (a
/// trusted candidate evicts the newest ordinary peer; an ordinary one is refused).
pub fn admit(
    trust: &Trust,
    banned: bool,
    connected: &[Connected],
    max_peers: usize,
    max_inbound: usize,
    candidate: &PeerId,
    inbound: bool,
) -> Admission {
    if connected.iter().any(|c| c.id == *candidate) {
        return Admission::Reject(DisconnectReason::AlreadyConnected);
    }
    let trusted = trust.is_trusted(candidate);
    if banned && !trusted {
        return Admission::Reject(DisconnectReason::UselessPeer);
    }
    if inbound && !trusted {
        let ordinary_inbound = connected.iter().filter(|c| c.inbound && !c.trusted).count();
        if ordinary_inbound >= max_inbound {
            return Admission::Reject(DisconnectReason::TooManyPeers);
        }
    }
    if connected.len() < max_peers {
        return Admission::Accept;
    }
    if trusted {
        if let Some(victim) = connected.iter().rev().find(|c| !c.trusted) {
            return Admission::AcceptEvicting(victim.id);
        }
    }
    Admission::Reject(DisconnectReason::TooManyPeers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B512;

    fn id(i: u8) -> PeerId {
        B512::repeat_byte(i)
    }

    #[test]
    fn admission_table() {
        let mut t = Trust::default();
        t.add_trusted(id(10));
        t.add_static(id(11));
        let c = |i: u8, trusted: bool| Connected {
            id: id(i),
            trusted,
            inbound: false,
            addr: None,
        };
        let full = [c(1, false), c(2, true), c(3, false)];
        // free slot
        assert_eq!(
            admit(&t, false, &full[..2], 3, 3, &id(20), false),
            Admission::Accept
        );
        // full: an ordinary peer is refused, a trusted or static one evicts the newest ordinary peer
        assert_eq!(
            admit(&t, false, &full, 3, 3, &id(20), false),
            Admission::Reject(DisconnectReason::TooManyPeers)
        );
        assert_eq!(
            admit(&t, false, &full, 3, 3, &id(10), false),
            Admission::AcceptEvicting(id(3))
        );
        assert_eq!(
            admit(&t, false, &full, 3, 3, &id(11), false),
            Admission::AcceptEvicting(id(3))
        );
        // full of trusted peers: nobody to evict
        let all_trusted = [c(2, true), c(4, true)];
        assert_eq!(
            admit(&t, false, &all_trusted, 2, 2, &id(10), false),
            Admission::Reject(DisconnectReason::TooManyPeers)
        );
        // a ban refuses an ordinary peer; a trusted peer keeps its preference
        assert_eq!(
            admit(&t, true, &[], 3, 3, &id(20), false),
            Admission::Reject(DisconnectReason::UselessPeer)
        );
        assert_eq!(
            admit(&t, true, &[], 3, 3, &id(10), false),
            Admission::Accept
        );
        // a duplicate is refused first, trusted or not
        assert_eq!(
            admit(&t, false, &full, 3, 3, &id(2), false),
            Admission::Reject(DisconnectReason::AlreadyConnected)
        );
        t.remove(&id(10));
        assert!(!t.is_trusted(&id(10)) && t.is_trusted(&id(11)));
        assert_eq!(t.statics().count(), 1);
    }

    #[test]
    fn inbound_peers_cannot_take_the_outbound_reserve() {
        let mut t = Trust::default();
        t.add_trusted(id(10));
        assert_eq!(max_inbound(50, 3), 34);
        assert_eq!(max_inbound(3, 3), 2);
        assert_eq!(max_inbound(5, 0), 5);
        let inb = |i: u8| Connected {
            id: id(i),
            trusted: false,
            inbound: true,
            addr: None,
        };
        let out = |i: u8| Connected {
            id: id(i),
            trusted: false,
            inbound: false,
            addr: None,
        };
        // 3 slots, 2 inbound: two inbound peers saturate the inbound share
        let two_in = [inb(1), inb(2)];
        assert_eq!(
            admit(&t, false, &two_in, 3, 2, &id(20), true),
            Admission::Reject(DisconnectReason::TooManyPeers)
        );
        // the reserved slot is still there for a peer we dial
        assert_eq!(
            admit(&t, false, &two_in, 3, 2, &id(20), false),
            Admission::Accept
        );
        // a disconnect of an inbound peer frees an inbound slot, an outbound one does not
        assert_eq!(
            admit(&t, false, &[inb(1), out(2)], 3, 2, &id(20), true),
            Admission::Accept
        );
        assert_eq!(
            admit(&t, false, &[inb(1), inb(2), out(3)], 4, 2, &id(20), true),
            Admission::Reject(DisconnectReason::TooManyPeers)
        );
        // a trusted inbound peer is not limited by the share, only by the total
        assert_eq!(
            admit(&t, false, &two_in, 3, 2, &id(10), true),
            Admission::Accept
        );
        assert_eq!(
            admit(&t, false, &[inb(1), inb(2), out(3)], 3, 2, &id(10), true),
            Admission::AcceptEvicting(id(3))
        );
    }

    /// #1585: with a cap of 2, a third ordinary inbound candidate from one /24 (or IPv6 /48) is
    /// refused; another prefix, a trusted session, an outbound one or a LAN address is not counted.
    #[test]
    fn inbound_sessions_are_capped_per_prefix() {
        let c = |i: u8, ip: &str, inbound: bool, trusted: bool| Connected {
            id: id(i),
            trusted,
            inbound,
            addr: Some(ip.parse().unwrap()),
        };
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let two = [
            c(1, "203.0.113.1", true, false),
            c(2, "203.0.113.200", true, false),
        ];
        assert!(prefix_full(&two, ip("203.0.113.77"), 2, None));
        assert!(!prefix_full(&two, ip("198.51.100.1"), 2, None));
        assert!(!prefix_full(&two, ip("203.0.113.77"), 3, None));
        assert!(!prefix_full(&two, ip("203.0.113.77"), 0, None), "0 is off");
        let mixed = [
            c(1, "203.0.113.1", true, false),
            c(2, "203.0.113.2", false, false),
            c(3, "203.0.113.3", true, true),
        ];
        assert!(!prefix_full(&mixed, ip("203.0.113.4"), 2, None));
        let v6 = [
            c(1, "2001:db8:1:1::1", true, false),
            c(2, "2001:db8:1:ffff::2", true, false),
        ];
        assert!(prefix_full(&v6, ip("2001:db8:1:42::9"), 2, None));
        assert!(!prefix_full(&v6, ip("2001:db8:2::9"), 2, None));
        let lan = [c(1, "10.0.0.1", true, false), c(2, "10.0.0.2", true, false)];
        assert!(!prefix_full(&lan, ip("10.0.0.3"), 2, None));
    }

    /// #2312: with an asmap, peers in different prefixes of one ASN share the cap; another ASN
    /// and an address the map does not cover are counted apart.
    #[test]
    fn with_an_asmap_the_cap_counts_per_asn() {
        let c = |i: u8, ip: &str| Connected {
            id: id(i),
            trusted: false,
            inbound: true,
            addr: Some(ip.parse().unwrap()),
        };
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let m =
            crate::asmap::AsMap::from_bytes(&crate::asmap::build::two_asns(100, 64_512)).unwrap();
        // 1.0.0.0/1 is ASN 100, 128.0.0.0/1 is ASN 64512
        let two = [c(1, "1.2.3.4"), c(2, "45.6.7.8")];
        assert!(
            !prefix_full(&two, ip("50.0.0.1"), 2, None),
            "three prefixes"
        );
        assert!(prefix_full(&two, ip("50.0.0.1"), 2, Some(&m)), "one ASN");
        assert!(
            !prefix_full(&two, ip("203.0.113.9"), 2, Some(&m)),
            "another ASN"
        );
        let v6 = [c(1, "2001:db8:1::1"), c(2, "2001:db8:1::2")];
        assert!(
            prefix_full(&v6, ip("2001:db8:1::3"), 2, Some(&m)),
            "uncovered: prefix"
        );
    }

    /// #2334: outbound sessions are capped per ASN with a map and per prefix without one; inbound
    /// and static or trusted sessions are not counted; 0 is off.
    #[test]
    fn outbound_sessions_are_capped_per_group() {
        let c = |i: u8, ip: &str, inbound: bool, trusted: bool| Connected {
            id: id(i),
            trusted,
            inbound,
            addr: Some(ip.parse().unwrap()),
        };
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let m =
            crate::asmap::AsMap::from_bytes(&crate::asmap::build::two_asns(100, 64_512)).unwrap();
        let out = [
            c(1, "1.2.3.4", false, false),
            c(2, "45.6.7.8", false, false),
        ];
        // with the map both are ASN 100: a third peer of that ASN is refused, ASN 64512 is not
        assert!(outbound_group_full(&out, ip("50.0.0.1"), 2, Some(&m)));
        assert!(!outbound_group_full(&out, ip("203.0.113.9"), 2, Some(&m)));
        // without a map they are two prefixes: each holds one
        assert!(!outbound_group_full(&out, ip("50.0.0.1"), 2, None));
        assert!(outbound_group_full(&out, ip("1.2.3.99"), 1, None));
        assert!(
            !outbound_group_full(&out, ip("1.2.3.99"), 0, None),
            "0 is off"
        );
        // inbound and trusted (static peers are trusted too) sessions do not count
        let mixed = [c(1, "1.2.3.4", true, false), c(2, "1.2.3.5", false, true)];
        assert!(!outbound_group_full(&mixed, ip("1.2.3.6"), 1, None));
        assert!(
            !prefix_full(&out, ip("1.2.3.6"), 1, None),
            "outbound is not inbound"
        );
        let lan = [c(1, "10.0.0.1", false, false)];
        assert!(!outbound_group_full(&lan, ip("10.0.0.2"), 1, None));
    }
}
