//! Gossip of BFT messages (Vote 0xe0, Timeout 0xe1, SyncInfo 0xe2): size caps, strict decode,
//! deduplication and one-time delivery to each peer. Pure state, no I/O.
//!
//! geth-XDC: `eth/bft/handler.go:32-56` (known-message caches keyed by the message hash, 131072
//! each; bounded forward queue), `:185-229` (dedup before verification), `eth/handler_xdc.go:28-100`
//! (broadcast to all peers), `eth/protocols/eth/handlers.go:1157-1185` (bodies are bare RLP).
//! geth drops a malformed message silently; ADR-007 section 5 scores it (Malformed, 10 points).
//!
//! Flow: [`Gossip::receive`] checks and dedups an inbound message. After the consensus engine
//! accepts it, [`Gossip::targets`] says which peers still need it. A message we create goes
//! through [`Gossip::originate`]; a signer's retry of the same message through [`Gossip::resend`].
//!
//! A repeat (ADR-010 section 16): a stalled round makes its signers re-sign the same timeout, byte for byte,
//! on every timer. Each copy is sent again to every peer ([`Gossip::resend`]), and a receiver hands a copy it
//! first saw at least [`REPEAT_AFTER`] ago to the engine once more ([`Receive::Repeat`]), at most once per
//! [`REPEAT_AFTER`] per hash. The engine finds it already held (no state change); the signer fence counts the
//! verified signature as live gossip. Relays of one copy arrive within that time and stay duplicates.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use alloy_primitives::{keccak256, B256};
use xone_primitives::limits::Offence;

use crate::eth::codes;
pub use crate::eth::BftMessage;
use crate::rlpx::PeerId;

/// Hashes remembered per peer. A round has at most 324 messages (108 masternodes, three kinds),
/// so this holds about three rounds. A peer costs about 100 KiB.
pub const PER_PEER_KNOWN: usize = 1024;
/// Hashes remembered across peers. geth keeps 131072 per kind (about 4 MB each); this is a
/// proposal sized to a few hundred rounds. ponytail: tune with the 6-node devnet.
pub const GLOBAL_KNOWN: usize = 32 * 1024;
/// A copy of a message first seen (or last repeated) at least this long ago is a [`Receive::Repeat`]. A relay of
/// one send arrives well within it; a signer's retry comes one V2 timeout period (10 s or more) later.
pub const REPEAT_AFTER: Duration = Duration::from_secs(5);
/// How many times [`Gossip::forget`] hands one hash back as new. A message the node cannot judge is
/// forgotten so that a later copy is taken again once its epoch is imported; past this count the hash
/// stays known, so a peer cannot replay one unjudgeable message without end. A copy that comes later
/// still reaches the engine as a [`Receive::Repeat`], at most once per [`REPEAT_AFTER`]. The count is per
/// message, not per sender: copies from any peer use it up, also honest relays of one message that several peers
/// send before its epoch is imported; such a message then waits for its next `Repeat`.
pub const MAX_FORGETS: u8 = 3;
/// Hashes whose forget count [`Gossip`] keeps; the oldest is dropped first, in the order first forgotten (FIFO,
/// not LRU). A peer that sends this many fresh unjudgeable messages pushes an older count out, and that hash gets
/// [`MAX_FORGETS`] more forgets: the bound limits the replays of one message, not the whole unjudgeable intake,
/// which the intake queue's per-peer share, the far-ahead drop and the replay score of the node bound. About 128 KiB.
pub const FORGET_KNOWN: usize = 4 * 1024;

/// A set of at most `cap` hashes. The oldest is forgotten first, so a message older than `cap`
/// newer ones can be delivered again; consumers drop stale rounds anyway. [`Self::remove`] is O(1): the
/// insertion order keeps a stale entry until eviction reaches it or a compaction drops it, and an entry
/// counts only while its stamp matches the set's.
#[derive(Debug)]
pub struct Known {
    set: HashMap<B256, u64>,
    order: VecDeque<(B256, u64)>,
    next: u64,
    cap: usize,
}

impl Known {
    pub fn new(cap: usize) -> Self {
        Self {
            set: HashMap::new(),
            order: VecDeque::new(),
            next: 0,
            cap: cap.max(1),
        }
    }

    pub fn contains(&self, h: &B256) -> bool {
        self.set.contains_key(h)
    }

    /// `true` if `h` was new.
    pub fn insert(&mut self, h: B256) -> bool {
        self.insert_evicting(h).0
    }

    /// [`Self::insert`], and the hash it forgot to stay within `cap`, if any.
    fn insert_evicting(&mut self, h: B256) -> (bool, Option<B256>) {
        if self.set.contains_key(&h) {
            return (false, None);
        }
        let stamp = self.next;
        self.next = self.next.wrapping_add(1);
        self.set.insert(h, stamp);
        self.order.push_back((h, stamp));
        let mut old = None;
        while self.set.len() > self.cap {
            let Some((o, s)) = self.order.pop_front() else {
                break;
            };
            if self.set.get(&o) == Some(&s) {
                self.set.remove(&o);
                old = Some(o);
            }
        }
        // removed entries wait in `order`; past twice the bound they are dropped in one pass
        if self.order.len() > self.cap.saturating_mul(2) {
            let set = &self.set;
            self.order.retain(|(o, s)| set.get(o) == Some(s));
        }
        (true, old)
    }

    pub fn remove(&mut self, h: &B256) {
        self.set.remove(h);
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

/// Outcome of an inbound message.
#[derive(Debug, PartialEq, Eq)]
pub enum Receive {
    /// First time we see it: verify it, then call [`Gossip::targets`].
    Accepted { msg: BftMessage, hash: B256 },
    /// Already seen (from any peer). Not an offence: honest peers relay the same message.
    Duplicate,
    /// Already seen, but first seen (or last repeated) at least [`REPEAT_AFTER`] ago: a signer's retry. Hand it
    /// to the engine like an accepted message (it is held already, so only the fence learns from it).
    Repeat { msg: BftMessage, hash: B256 },
    /// The sender is not registered; the message is dropped.
    UnknownPeer,
    /// Score the sender with this offence; the message is dropped.
    Reject(Offence),
}

#[derive(Debug)]
pub struct Gossip {
    global: Known,
    /// When each hash in `global` was first seen or last handed on as a [`Receive::Repeat`].
    seen_at: HashMap<B256, Instant>,
    peers: BTreeMap<PeerId, Known>,
    per_peer: usize,
    /// How many times each recently forgotten hash was forgotten, at most [`FORGET_KNOWN`] hashes.
    forgets: HashMap<B256, u8>,
    /// The hashes of `forgets` in the order they were first forgotten.
    forget_order: VecDeque<B256>,
}

impl Default for Gossip {
    fn default() -> Self {
        Self::new(GLOBAL_KNOWN, PER_PEER_KNOWN)
    }
}

impl Gossip {
    pub fn new(global: usize, per_peer: usize) -> Self {
        Self {
            global: Known::new(global),
            seen_at: HashMap::new(),
            peers: BTreeMap::new(),
            per_peer,
            forgets: HashMap::new(),
            forget_order: VecDeque::new(),
        }
    }

    pub fn add_peer(&mut self, id: PeerId) {
        self.peers
            .entry(id)
            .or_insert_with(|| Known::new(self.per_peer));
    }

    pub fn remove_peer(&mut self, id: &PeerId) {
        self.peers.remove(id);
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// An inbound message `body` with BFT message `code` from `from`. The size cap is checked
    /// before the body is decoded (ADR-007 section 5); the decode is strict and the message
    /// must re-encode to the same bytes, so the hash of the bytes is the hash of the message.
    pub fn receive(&mut self, from: &PeerId, code: u64, body: &[u8]) -> Receive {
        self.receive_at(from, code, body, Instant::now())
    }

    /// [`Self::receive`] at `now` (tests drive the clock).
    pub fn receive_at(&mut self, from: &PeerId, code: u64, body: &[u8], now: Instant) -> Receive {
        let Some(known) = self.peers.get_mut(from) else {
            return Receive::UnknownPeer;
        };
        if !codes::is_bft(code) {
            return Receive::Reject(Offence::Malformed);
        }
        if body.len() > codes::max_size(code) {
            return Receive::Reject(Offence::Oversized);
        }
        let msg = match BftMessage::decode_body(code, body) {
            Ok(m) if m.encode_body() == body => m,
            _ => return Receive::Reject(Offence::Malformed),
        };
        let hash = keccak256(body);
        known.insert(hash);
        if self.remember(hash, now) {
            return Receive::Accepted { msg, hash };
        }
        match self.seen_at.get_mut(&hash) {
            Some(at) if now.saturating_duration_since(*at) >= REPEAT_AFTER => {
                *at = now;
                Receive::Repeat { msg, hash }
            }
            _ => Receive::Duplicate,
        }
    }

    /// Insert `hash` into the global set at `now`; `true` if it was new.
    fn remember(&mut self, hash: B256, now: Instant) -> bool {
        let (new, old) = self.global.insert_evicting(hash);
        if let Some(o) = old {
            self.seen_at.remove(&o);
        }
        if new {
            self.seen_at.insert(hash, now);
        }
        new
    }

    /// Peers that have not yet seen `hash`, except `except` (the sender). Each is marked as
    /// knowing it, so a second call returns only peers added since: one delivery per peer.
    pub fn targets(&mut self, hash: &B256, except: Option<&PeerId>) -> Vec<PeerId> {
        let mut out = Vec::new();
        for (id, known) in &mut self.peers {
            if Some(id) != except && known.insert(*hash) {
                out.push(*id);
            }
        }
        out
    }

    /// A message we created: remember it globally so an echo is a duplicate, and return every
    /// peer that has not seen it.
    pub fn originate(&mut self, msg: &BftMessage) -> (B256, Vec<PeerId>) {
        let hash = keccak256(msg.encode_body());
        self.remember(hash, Instant::now());
        let to = self.targets(&hash, None);
        (hash, to)
    }

    /// A retry of a message we created (the same timeout or vote of a round that did not advance): every
    /// peer gets it again, also those marked as knowing it, so their fence hears a live signer
    /// (ADR-010 section 16). Each is marked as knowing it.
    pub fn resend(&mut self, msg: &BftMessage) -> (B256, Vec<PeerId>) {
        let hash = keccak256(msg.encode_body());
        self.remember(hash, Instant::now());
        let to = self
            .peers
            .iter_mut()
            .map(|(id, known)| {
                known.insert(hash);
                *id
            })
            .collect();
        (hash, to)
    }

    /// `to` did not get `hash` (its queue was full): the next `targets` or `originate` offers it again.
    pub fn unmark(&mut self, to: &PeerId, hash: &B256) {
        if let Some(k) = self.peers.get_mut(to) {
            k.remove(hash);
        }
    }

    /// An accepted message the node could not judge yet (its epoch's masternode set is not imported, or
    /// consensus is not seeded): forget it globally, so a later copy from any peer is accepted again.
    /// The peers marked as knowing it stay marked: nobody gets it back from us.
    ///
    /// One hash is forgotten at most [`MAX_FORGETS`] times; after that it stays known (a later copy is a
    /// [`Receive::Duplicate`], or a [`Receive::Repeat`] once per [`REPEAT_AFTER`]) and this returns `false`.
    pub fn forget(&mut self, hash: &B256) -> bool {
        let n = if let Some(n) = self.forgets.get_mut(hash) {
            *n = n.saturating_add(1);
            *n
        } else {
            self.forgets.insert(*hash, 1);
            self.forget_order.push_back(*hash);
            while self.forgets.len() > FORGET_KNOWN {
                let Some(old) = self.forget_order.pop_front() else {
                    break;
                };
                self.forgets.remove(&old);
            }
            1
        };
        if n > MAX_FORGETS {
            return false;
        }
        self.global.remove(hash);
        self.seen_at.remove(hash);
        true
    }

    /// How many hashes `id` is marked as knowing; `None` if it is not a registered peer.
    pub fn peer_known_len(&self, id: &PeerId) -> Option<usize> {
        self.peers.get(id).map(Known::len)
    }

    pub fn global_len(&self) -> usize {
        self.global.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B512;
    use xone_primitives::{BlockInfo, SyncInfo, Timeout, Vote};

    fn peer(i: u8) -> PeerId {
        B512::repeat_byte(i)
    }

    fn vote(round: u64) -> BftMessage {
        BftMessage::Vote(Vote {
            proposed_block_info: BlockInfo {
                hash: B256::repeat_byte(1),
                round,
                number: 10,
            },
            signature: vec![7; 65].into(),
            gap_number: 450,
        })
    }

    fn gossip(n: u8) -> Gossip {
        let mut g = Gossip::default();
        for i in 1..=n {
            g.add_peer(peer(i));
        }
        g
    }

    #[test]
    fn each_message_reaches_each_peer_once() {
        let mut g = gossip(5);
        let m = vote(1);
        let body = m.encode_body();
        // peer 1 sends it: accepted, then relayed to the four others, never back to peer 1
        let Receive::Accepted { msg, hash } = g.receive(&peer(1), codes::VOTE, &body) else {
            panic!()
        };
        assert_eq!(msg, m);
        let to = g.targets(&hash, Some(&peer(1)));
        assert_eq!(to, vec![peer(2), peer(3), peer(4), peer(5)]);
        // the same message from peers 2 and 3, and a second relay call: nothing more is sent
        assert_eq!(g.receive(&peer(2), codes::VOTE, &body), Receive::Duplicate);
        assert_eq!(g.receive(&peer(3), codes::VOTE, &body), Receive::Duplicate);
        assert!(g.targets(&hash, None).is_empty());
        // a peer that joins later gets it once
        g.add_peer(peer(6));
        assert_eq!(g.targets(&hash, None), vec![peer(6)]);
        assert!(g.targets(&hash, None).is_empty());
    }

    #[test]
    fn own_message_is_sent_once_and_its_echo_is_a_duplicate() {
        let mut g = gossip(3);
        let m = vote(2);
        let (hash, to) = g.originate(&m);
        assert_eq!(to.len(), 3);
        assert!(g.originate(&m).1.is_empty());
        assert_eq!(
            g.receive(&peer(1), codes::VOTE, &m.encode_body()),
            Receive::Duplicate
        );
        assert_eq!(hash, keccak256(m.encode_body()));
        // a message with another signature is another message
        let other = BftMessage::Timeout(Timeout {
            round: 2,
            signature: vec![1; 65].into(),
            gap_number: 450,
        });
        assert_eq!(g.originate(&other).1.len(), 3);
    }

    #[test]
    fn size_caps_malformed_and_non_canonical_are_scored() {
        let mut g = gossip(1);
        let p = peer(1);
        // over the cap: Oversized, decided before decoding (the body is not even valid RLP)
        assert_eq!(
            g.receive(&p, codes::VOTE, &vec![0xff; codes::MAX_VOTE + 1]),
            Receive::Reject(Offence::Oversized)
        );
        assert_eq!(
            g.receive(&p, codes::TIMEOUT, &vec![0; codes::MAX_TIMEOUT + 1]),
            Receive::Reject(Offence::Oversized)
        );
        assert_eq!(
            g.receive(&p, codes::SYNC_INFO, &vec![0; codes::MAX_SYNC_INFO + 1]),
            Receive::Reject(Offence::Oversized)
        );
        // within the cap but not a message
        for body in [&[][..], &[0x80], &[0xc0], &[0xff; 50]] {
            assert_eq!(
                g.receive(&p, codes::VOTE, body),
                Receive::Reject(Offence::Malformed),
                "{body:?}"
            );
        }
        // a Vote body under the Timeout code, trailing byte, truncation
        let body = vote(3).encode_body();
        assert_eq!(
            g.receive(&p, codes::TIMEOUT, &body),
            Receive::Reject(Offence::Malformed)
        );
        let mut longer = body.clone();
        longer.push(0);
        assert_eq!(
            g.receive(&p, codes::VOTE, &longer),
            Receive::Reject(Offence::Malformed)
        );
        assert_eq!(
            g.receive(&p, codes::VOTE, &body[..body.len() - 1]),
            Receive::Reject(Offence::Malformed)
        );
        // not a BFT code at all
        assert_eq!(
            g.receive(&p, codes::NEW_BLOCK, &body),
            Receive::Reject(Offence::Malformed)
        );
        // nothing rejected was remembered: the good message is still new
        assert!(matches!(
            g.receive(&p, codes::VOTE, &body),
            Receive::Accepted { .. }
        ));
        assert_eq!(
            g.receive(&peer(9), codes::VOTE, &body),
            Receive::UnknownPeer
        );
        // a SyncInfo of 108 + 108 signatures fits its cap
        let sig: alloy_primitives::Bytes = vec![0; 65].into();
        let big = BftMessage::SyncInfo(SyncInfo {
            highest_quorum_cert: xone_primitives::QuorumCert {
                proposed_block_info: BlockInfo {
                    hash: B256::ZERO,
                    round: 1,
                    number: 1,
                },
                signatures: vec![sig.clone(); 108],
                gap_number: 450,
            },
            highest_timeout_cert: xone_primitives::TimeoutCert {
                round: 1,
                signatures: vec![sig; 108],
                gap_number: 450,
            },
        });
        assert!(big.encode_body().len() < codes::MAX_SYNC_INFO);
        assert!(matches!(
            g.receive(&p, codes::SYNC_INFO, &big.encode_body()),
            Receive::Accepted { .. }
        ));
    }

    #[test]
    fn memory_is_bounded() {
        let mut k = Known::new(8);
        for i in 0..1000u32 {
            k.insert(keccak256(i.to_be_bytes()));
            assert!(k.len() <= 8);
        }
        assert!(
            k.contains(&keccak256(999u32.to_be_bytes()))
                && !k.contains(&keccak256(0u32.to_be_bytes()))
        );
        let mut g = Gossip::new(16, 4);
        g.add_peer(peer(1));
        for round in 0..500 {
            let body = vote(round).encode_body();
            g.receive(&peer(1), codes::VOTE, &body);
            assert!(g.global_len() <= 16);
            assert!(g.seen_at.len() <= 16);
        }
        g.remove_peer(&peer(1));
        assert_eq!(g.peer_count(), 0);
    }

    /// ADR-010 section 16: a signer's retry of the same message reaches every peer again, and a receiver hands
    /// it on once more only when its first copy is at least `REPEAT_AFTER` old, at most once per
    /// `REPEAT_AFTER` per hash. Relays of one send stay duplicates.
    #[test]
    fn a_retry_is_sent_again_and_repeated_once_per_window() {
        let mut g = gossip(3);
        let m = BftMessage::Timeout(Timeout {
            round: 7,
            signature: vec![3; 65].into(),
            gap_number: 450,
        });
        assert_eq!(g.originate(&m).1.len(), 3);
        assert!(
            g.originate(&m).1.is_empty(),
            "a plain send is once per peer"
        );
        assert_eq!(g.resend(&m).1, vec![peer(1), peer(2), peer(3)]);
        assert_eq!(g.resend(&m).1.len(), 3, "every retry reaches every peer");

        let mut r = gossip(3);
        let body = m.encode_body();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        assert!(matches!(
            r.receive_at(&peer(1), codes::TIMEOUT, &body, t0),
            Receive::Accepted { .. }
        ));
        // relays of the same send: duplicates
        assert_eq!(
            r.receive_at(&peer(2), codes::TIMEOUT, &body, at(1)),
            Receive::Duplicate
        );
        assert_eq!(
            r.receive_at(&peer(1), codes::TIMEOUT, &body, at(4)),
            Receive::Duplicate
        );
        // the signer's retry one period later: handed on once
        assert!(matches!(
            r.receive_at(&peer(1), codes::TIMEOUT, &body, at(10)),
            Receive::Repeat { .. }
        ));
        // its relays, and a flood of copies, wait for the next window
        for s in 10..15 {
            assert_eq!(
                r.receive_at(&peer(3), codes::TIMEOUT, &body, at(s)),
                Receive::Duplicate
            );
        }
        assert!(matches!(
            r.receive_at(&peer(2), codes::TIMEOUT, &body, at(15)),
            Receive::Repeat { .. }
        ));
    }

    /// The seen-cache bounds the issue pins: 32,768 hashes across peers and 1,024 per peer, the oldest
    /// forgotten first, however many distinct messages arrive.
    #[test]
    fn the_seen_cache_stays_within_its_bound_over_100_000_messages() {
        assert_eq!(GLOBAL_KNOWN, 32_768);
        assert_eq!(PER_PEER_KNOWN, 1_024);
        let mut g = gossip(2);
        let mut first = None;
        for round in 0..100_000 {
            let body = vote(round).encode_body();
            let Receive::Accepted { hash, .. } = g.receive(&peer(1), codes::VOTE, &body) else {
                panic!("round {round} is new")
            };
            first.get_or_insert(hash);
            // every other message is forgotten and taken again: removals keep the bound too
            if round % 2 == 0 {
                g.forget(&hash);
                assert!(matches!(
                    g.receive(&peer(2), codes::VOTE, &body),
                    Receive::Accepted { .. }
                ));
            }
            assert!(g.global_len() <= GLOBAL_KNOWN);
            assert!(g.seen_at.len() <= GLOBAL_KNOWN);
            assert!(g.global.order.len() <= 2 * GLOBAL_KNOWN + 1);
            assert!(g.peer_known_len(&peer(1)).unwrap() <= PER_PEER_KNOWN);
            assert!(g.peer_known_len(&peer(2)).unwrap() <= PER_PEER_KNOWN);
        }
        assert_eq!(g.global_len(), GLOBAL_KNOWN);
        assert!(!g.global.contains(&first.unwrap()), "oldest first");
    }

    /// A message the node could not judge is forgotten: a later copy from another peer is accepted again,
    /// and the peers already marked (its first sender) are still never sent it.
    #[test]
    fn a_forgotten_message_is_accepted_again_and_never_sent_back() {
        let mut g = gossip(3);
        let body = vote(9).encode_body();
        let Receive::Accepted { hash, .. } = g.receive(&peer(1), codes::VOTE, &body) else {
            panic!()
        };
        assert_eq!(g.receive(&peer(2), codes::VOTE, &body), Receive::Duplicate);
        g.forget(&hash);
        assert!(matches!(
            g.receive(&peer(2), codes::VOTE, &body),
            Receive::Accepted { .. }
        ));
        assert_eq!(g.targets(&hash, Some(&peer(2))), vec![peer(3)]);
    }

    /// One unjudgeable message is taken as new at most `MAX_FORGETS` + 1 times: after the last forget its
    /// copies are duplicates, and a copy after `REPEAT_AFTER` is a repeat, so it can still be judged once
    /// its epoch is imported but costs the engine at most one step per `REPEAT_AFTER`.
    #[test]
    fn a_message_is_forgotten_at_most_max_forgets_times() {
        assert_eq!(MAX_FORGETS, 3);
        let mut g = gossip(2);
        let body = vote(11).encode_body();
        let t0 = Instant::now();
        let mut accepted = 0;
        let mut hash = B256::ZERO;
        for _ in 0..10 {
            match g.receive_at(&peer(1), codes::VOTE, &body, t0) {
                Receive::Accepted { hash: h, .. } => {
                    accepted += 1;
                    hash = h;
                }
                Receive::Duplicate => {}
                other => panic!("{other:?}"),
            }
            g.forget(&hash);
        }
        assert_eq!(accepted, usize::from(MAX_FORGETS) + 1);
        assert!(!g.forget(&hash), "past the bound the hash stays known");
        assert_eq!(
            g.receive_at(&peer(2), codes::VOTE, &body, t0),
            Receive::Duplicate
        );
        let later = t0 + REPEAT_AFTER;
        assert!(matches!(
            g.receive_at(&peer(2), codes::VOTE, &body, later),
            Receive::Repeat { .. }
        ));
        assert_eq!(
            g.receive_at(&peer(1), codes::VOTE, &body, later),
            Receive::Duplicate
        );
        // another message is not affected
        let other = vote(12).encode_body();
        let Receive::Accepted { hash: h2, .. } = g.receive_at(&peer(1), codes::VOTE, &other, t0)
        else {
            panic!()
        };
        assert!(g.forget(&h2));
        assert!(matches!(
            g.receive_at(&peer(2), codes::VOTE, &other, t0),
            Receive::Accepted { .. }
        ));
    }

    /// The forget count is per message, from any peer: four peers that each relay one unjudgeable vote use it
    /// up, and the fifth copy is a duplicate. Once the node can judge the vote (it stops forgetting it), a copy
    /// `REPEAT_AFTER` after the last acceptance is a `Repeat` and reaches the engine.
    #[test]
    fn copies_from_any_peer_use_up_the_forget_count() {
        let mut g = gossip(5);
        let body = vote(21).encode_body();
        let t0 = Instant::now();
        for p in 1..=MAX_FORGETS + 1 {
            let Receive::Accepted { hash, .. } = g.receive_at(&peer(p), codes::VOTE, &body, t0)
            else {
                panic!("peer {p}")
            };
            assert_eq!(g.forget(&hash), p <= MAX_FORGETS, "peer {p}");
        }
        assert_eq!(
            g.receive_at(&peer(5), codes::VOTE, &body, t0),
            Receive::Duplicate
        );
        assert!(matches!(
            g.receive_at(&peer(5), codes::VOTE, &body, t0 + REPEAT_AFTER),
            Receive::Repeat { .. }
        ));
    }

    /// The forget counts stay within `FORGET_KNOWN` hashes however many distinct messages are forgotten;
    /// the oldest count is dropped first, so its hash can be forgotten again.
    #[test]
    fn the_forget_counts_stay_within_their_bound() {
        let mut g = gossip(1);
        let hashes: Vec<B256> = (0..FORGET_KNOWN + 100)
            .map(|i| keccak256(i.to_be_bytes()))
            .collect();
        for h in &hashes {
            for _ in 0..=MAX_FORGETS {
                g.forget(h);
            }
            assert!(g.forgets.len() <= FORGET_KNOWN);
            assert!(g.forget_order.len() <= FORGET_KNOWN);
        }
        assert!(g.forget(&hashes[0]), "the oldest count was dropped");
        assert!(!g.forget(&hashes[hashes.len() - 1]));
    }

    /// a peer whose send failed is unmarked, and the next send of the same message reaches
    /// it and only it (it was marked before the send and never offered again).
    #[test]
    fn an_unmarked_peer_is_offered_the_message_again() {
        let mut g = gossip(3);
        let m = vote(5);
        let (hash, to) = g.originate(&m);
        assert_eq!(to.len(), 3);
        g.unmark(&peer(2), &hash);
        assert_eq!(g.originate(&m).1, vec![peer(2)]);
        assert!(g.originate(&m).1.is_empty(), "one delivery per peer");
        g.unmark(&peer(3), &hash);
        assert_eq!(g.targets(&hash, Some(&peer(1))), vec![peer(3)]);
    }
}
