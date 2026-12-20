//! Announce-and-fetch gossip for PQ votes and timeouts (XDPoS PQ Consensus v0.5 section 5.7),
//! replacing full-payload flooding. Pure deterministic state machine: no I/O, no wall clock;
//! time is an explicit logical tick supplied by the caller.
//!
//! Devnet-only library behind the `pq-devnet` feature; nothing is wired into peer sessions.
//! Nothing here activates on any live network without a fork-block decision by the owner.
//!
//! Flow: a peer announces `(round, block_hash, signer, scheme_id, digest)`. If the digest is
//! unknown and not already in flight, the receiver fetches the payload once from one announcer.
//! Further announcers of the same digest are remembered as alternates. If the fetch times out
//! or the payload is invalid, the next alternate is tried. Payloads are accepted only from the
//! peer that was asked, only within the size cap, and only if `keccak256(payload)` equals the
//! digest. Signature verification itself stays with the existing consensus verifier.
//!
//! Side-channel note: announcements, digests and payloads are public gossip data; no secret key
//! material is handled.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use alloy_primitives::{keccak256, Address, B256};

/// Maximum payload bytes accepted for one vote or timeout body.
pub const MAX_VOTE_PAYLOAD_BYTES: usize = 16 * 1024;
/// Maximum in-flight fetches per peer.
pub const MAX_INFLIGHT_PER_PEER: usize = 8;
/// Maximum in-flight fetches overall.
pub const MAX_INFLIGHT_TOTAL: usize = 1024;
/// Maximum alternate announcers remembered per digest.
pub const MAX_ANNOUNCERS_PER_DIGEST: usize = 8;
/// Maximum remembered known digests.
pub const MAX_KNOWN_DIGESTS: usize = 131_072;
/// Logical ticks before a fetch times out.
pub const FETCH_TIMEOUT_TICKS: u64 = 4;
/// Maximum fetch attempts (across announcers) per digest.
pub const MAX_FETCH_ATTEMPTS: u8 = 3;

/// Compact announcement of a PQ vote or timeout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteAnnouncement {
    pub round: u64,
    pub block_hash: B256,
    pub signer: Address,
    pub scheme_id: u16,
    pub digest: B256,
}

/// A fetch the caller must send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FetchRequest {
    pub peer: u64,
    pub digest: B256,
}

/// Outcome of an announcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnnounceOutcome {
    /// Unknown digest: fetch it from this announcer.
    Fetch(FetchRequest),
    /// Digest already known locally.
    AlreadyKnown,
    /// Digest already being fetched; announcer remembered as an alternate.
    Coalesced,
    /// Not fetched because a cap was reached.
    Capped,
    /// Announcement is malformed (zero scheme or zero digest).
    Invalid,
}

/// Outcome of a delivered payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PayloadOutcome {
    /// Valid payload for an outstanding fetch; hand to the verifier.
    Accepted {
        announcement: VoteAnnouncement,
        payload: Vec<u8>,
    },
    /// Payload from a peer that was not asked for this digest.
    Unsolicited,
    /// Payload exceeds the size cap.
    Oversized,
    /// Payload hash does not match the digest.
    DigestMismatch,
    /// Fetch failed and was retried with another announcer.
    Retry(FetchRequest),
    /// Fetch failed and no alternate announcer or attempt remains.
    Dropped,
}

#[derive(Clone, Debug)]
struct Inflight {
    announcement: VoteAnnouncement,
    requested_from: u64,
    requested_at: u64,
    attempts: u8,
    alternates: VecDeque<u64>,
    tried: BTreeSet<u64>,
}

/// Per-peer counters for scoring.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerScore {
    pub unsolicited: u32,
    pub oversized: u32,
    pub digest_mismatch: u32,
    pub timeouts: u32,
}

/// Announce-and-fetch state.
#[derive(Clone, Debug, Default)]
pub struct VoteFetch {
    known: BTreeSet<B256>,
    known_order: VecDeque<B256>,
    inflight: BTreeMap<B256, Inflight>,
    per_peer: BTreeMap<u64, usize>,
    scores: BTreeMap<u64, PeerScore>,
}

impl VoteFetch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_known(&self, digest: B256) -> bool {
        self.known.contains(&digest)
    }

    pub fn inflight_len(&self) -> usize {
        self.inflight.len()
    }

    pub fn inflight_for_peer(&self, peer: u64) -> usize {
        self.per_peer.get(&peer).copied().unwrap_or(0)
    }

    pub fn score(&self, peer: u64) -> PeerScore {
        self.scores.get(&peer).copied().unwrap_or(PeerScore {
            unsolicited: 0,
            oversized: 0,
            digest_mismatch: 0,
            timeouts: 0,
        })
    }

    /// Mark a digest as known (for example a vote we created or verified through another path).
    pub fn mark_known(&mut self, digest: B256) {
        if self.known.insert(digest) {
            self.known_order.push_back(digest);
            while self.known_order.len() > MAX_KNOWN_DIGESTS {
                if let Some(old) = self.known_order.pop_front() {
                    self.known.remove(&old);
                }
            }
        }
        if let Some(f) = self.inflight.remove(&digest) {
            self.dec_peer(f.requested_from);
        }
    }

    fn dec_peer(&mut self, peer: u64) {
        if let Some(n) = self.per_peer.get_mut(&peer) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_peer.remove(&peer);
            }
        }
    }

    fn can_request(&self, peer: u64) -> bool {
        self.inflight.len() < MAX_INFLIGHT_TOTAL
            && self.inflight_for_peer(peer) < MAX_INFLIGHT_PER_PEER
    }

    fn start(
        &mut self,
        announcement: VoteAnnouncement,
        peer: u64,
        tick: u64,
        attempts: u8,
        alternates: VecDeque<u64>,
        mut tried: BTreeSet<u64>,
    ) -> FetchRequest {
        tried.insert(peer);
        self.inflight.insert(
            announcement.digest,
            Inflight {
                announcement,
                requested_from: peer,
                requested_at: tick,
                attempts,
                alternates,
                tried,
            },
        );
        *self.per_peer.entry(peer).or_insert(0) += 1;
        FetchRequest {
            peer,
            digest: announcement.digest,
        }
    }

    /// Handle an announcement from `peer` at logical `tick`.
    pub fn on_announce(&mut self, peer: u64, a: VoteAnnouncement, tick: u64) -> AnnounceOutcome {
        if a.scheme_id == 0 || a.digest.is_zero() {
            return AnnounceOutcome::Invalid;
        }
        if self.known.contains(&a.digest) {
            return AnnounceOutcome::AlreadyKnown;
        }
        if let Some(f) = self.inflight.get_mut(&a.digest) {
            if !f.tried.contains(&peer)
                && !f.alternates.contains(&peer)
                && f.alternates.len() < MAX_ANNOUNCERS_PER_DIGEST
            {
                f.alternates.push_back(peer);
            }
            return AnnounceOutcome::Coalesced;
        }
        if !self.can_request(peer) {
            return AnnounceOutcome::Capped;
        }
        AnnounceOutcome::Fetch(self.start(a, peer, tick, 1, VecDeque::new(), BTreeSet::new()))
    }

    /// Fail the fetch of `digest` and try the next alternate announcer, if any.
    fn fail_over(&mut self, digest: B256, tick: u64) -> PayloadOutcome {
        let Some(mut f) = self.inflight.remove(&digest) else {
            return PayloadOutcome::Dropped;
        };
        self.dec_peer(f.requested_from);
        if f.attempts >= MAX_FETCH_ATTEMPTS {
            return PayloadOutcome::Dropped;
        }
        while let Some(next) = f.alternates.pop_front() {
            if f.tried.contains(&next) || !self.can_request(next) {
                continue;
            }
            let attempts = f.attempts.saturating_add(1);
            let req = self.start(f.announcement, next, tick, attempts, f.alternates, f.tried);
            return PayloadOutcome::Retry(req);
        }
        PayloadOutcome::Dropped
    }

    /// Handle a payload delivered by `peer` for `digest` at logical `tick`.
    pub fn on_payload(
        &mut self,
        peer: u64,
        digest: B256,
        payload: &[u8],
        tick: u64,
    ) -> PayloadOutcome {
        let Some(f) = self.inflight.get(&digest) else {
            if payload.len() > MAX_VOTE_PAYLOAD_BYTES {
                self.scores.entry(peer).or_default().oversized =
                    self.score(peer).oversized.saturating_add(1);
            } else {
                self.scores.entry(peer).or_default().unsolicited =
                    self.score(peer).unsolicited.saturating_add(1);
            }
            return PayloadOutcome::Unsolicited;
        };
        if f.requested_from != peer {
            self.scores.entry(peer).or_default().unsolicited =
                self.score(peer).unsolicited.saturating_add(1);
            return PayloadOutcome::Unsolicited;
        }
        if payload.len() > MAX_VOTE_PAYLOAD_BYTES {
            self.scores.entry(peer).or_default().oversized =
                self.score(peer).oversized.saturating_add(1);
            let out = self.fail_over(digest, tick);
            return if matches!(out, PayloadOutcome::Retry(_)) {
                out
            } else {
                PayloadOutcome::Oversized
            };
        }
        if keccak256(payload) != digest {
            self.scores.entry(peer).or_default().digest_mismatch =
                self.score(peer).digest_mismatch.saturating_add(1);
            let out = self.fail_over(digest, tick);
            return if matches!(out, PayloadOutcome::Retry(_)) {
                out
            } else {
                PayloadOutcome::DigestMismatch
            };
        }
        let Some(f) = self.inflight.remove(&digest) else {
            return PayloadOutcome::Dropped;
        };
        self.dec_peer(f.requested_from);
        self.mark_known(digest);
        PayloadOutcome::Accepted {
            announcement: f.announcement,
            payload: payload.to_vec(),
        }
    }

    /// Advance logical time: time out stale fetches and retry with alternates.
    pub fn on_tick(&mut self, tick: u64) -> Vec<PayloadOutcome> {
        let expired: Vec<B256> = self
            .inflight
            .iter()
            .filter(|(_, f)| tick.saturating_sub(f.requested_at) >= FETCH_TIMEOUT_TICKS)
            .map(|(d, _)| *d)
            .collect();
        let mut out = Vec::new();
        for d in expired {
            if let Some(f) = self.inflight.get(&d) {
                let p = f.requested_from;
                self.scores.entry(p).or_default().timeouts =
                    self.score(p).timeouts.saturating_add(1);
            }
            out.push(self.fail_over(d, tick));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ann(payload: &[u8]) -> VoteAnnouncement {
        VoteAnnouncement {
            round: 7,
            block_hash: B256::repeat_byte(1),
            signer: Address::repeat_byte(2),
            scheme_id: 0x0006,
            digest: keccak256(payload),
        }
    }

    #[test]
    fn fetch_on_miss_and_no_fetch_on_hit() {
        let mut g = VoteFetch::new();
        let body = b"vote-body-1".to_vec();
        let a = ann(&body);
        assert_eq!(
            g.on_announce(10, a, 0),
            AnnounceOutcome::Fetch(FetchRequest {
                peer: 10,
                digest: a.digest
            })
        );
        let out = g.on_payload(10, a.digest, &body, 1);
        assert!(matches!(out, PayloadOutcome::Accepted { .. }));
        assert!(g.is_known(a.digest));
        assert_eq!(g.inflight_len(), 0);
        assert_eq!(g.on_announce(11, a, 2), AnnounceOutcome::AlreadyKnown);
    }

    #[test]
    fn announcements_from_many_peers_coalesce_into_one_fetch() {
        let mut g = VoteFetch::new();
        let a = ann(b"vote-body-2");
        assert!(matches!(g.on_announce(1, a, 0), AnnounceOutcome::Fetch(_)));
        for p in 2..=20 {
            assert_eq!(g.on_announce(p, a, 0), AnnounceOutcome::Coalesced);
        }
        assert_eq!(g.on_announce(1, a, 0), AnnounceOutcome::Coalesced);
        assert_eq!(g.inflight_len(), 1);
        assert_eq!(g.inflight_for_peer(1), 1);
    }

    #[test]
    fn timeout_retries_with_alternate_announcer() {
        let mut g = VoteFetch::new();
        let body = b"vote-body-3".to_vec();
        let a = ann(&body);
        g.on_announce(1, a, 0);
        g.on_announce(2, a, 0);
        g.on_announce(3, a, 0);
        assert!(g.on_tick(FETCH_TIMEOUT_TICKS - 1).is_empty());
        let out = g.on_tick(FETCH_TIMEOUT_TICKS);
        assert_eq!(
            out,
            vec![PayloadOutcome::Retry(FetchRequest {
                peer: 2,
                digest: a.digest
            })]
        );
        assert_eq!(g.score(1).timeouts, 1);
        assert_eq!(g.inflight_for_peer(1), 0);
        // late payload from the timed-out peer is unsolicited for this fetch
        assert_eq!(
            g.on_payload(1, a.digest, &body, 5),
            PayloadOutcome::Unsolicited
        );
        let out = g.on_tick(2 * FETCH_TIMEOUT_TICKS);
        assert_eq!(
            out,
            vec![PayloadOutcome::Retry(FetchRequest {
                peer: 3,
                digest: a.digest
            })]
        );
        assert!(matches!(
            g.on_payload(3, a.digest, &body, 9),
            PayloadOutcome::Accepted { .. }
        ));
    }

    #[test]
    fn attempts_are_bounded_and_drop_without_alternates() {
        let mut g = VoteFetch::new();
        let a = ann(b"vote-body-4");
        g.on_announce(1, a, 0);
        for p in 2..=6 {
            g.on_announce(p, a, 0);
        }
        let mut retries = 0;
        let mut t = 0;
        for _ in 0..5 {
            t += FETCH_TIMEOUT_TICKS;
            for o in g.on_tick(t) {
                if matches!(o, PayloadOutcome::Retry(_)) {
                    retries += 1;
                }
            }
        }
        assert_eq!(retries, usize::from(MAX_FETCH_ATTEMPTS - 1));
        assert_eq!(g.inflight_len(), 0);
        // dropped digest can be fetched again from a fresh announcement
        assert!(matches!(g.on_announce(9, a, t), AnnounceOutcome::Fetch(_)));

        let mut g = VoteFetch::new();
        g.on_announce(1, a, 0);
        assert_eq!(
            g.on_tick(FETCH_TIMEOUT_TICKS),
            vec![PayloadOutcome::Dropped]
        );
    }

    #[test]
    fn bad_unsolicited_and_oversized_payloads_are_scored() {
        let mut g = VoteFetch::new();
        let body = b"vote-body-5".to_vec();
        let a = ann(&body);
        // unsolicited
        assert_eq!(
            g.on_payload(4, a.digest, &body, 0),
            PayloadOutcome::Unsolicited
        );
        assert_eq!(g.score(4).unsolicited, 1);
        let big = vec![0u8; MAX_VOTE_PAYLOAD_BYTES + 1];
        assert_eq!(
            g.on_payload(4, keccak256(&big), &big, 0),
            PayloadOutcome::Unsolicited
        );
        assert_eq!(g.score(4).oversized, 1);

        g.on_announce(1, a, 0);
        // wrong peer delivering the right body
        assert_eq!(
            g.on_payload(2, a.digest, &body, 0),
            PayloadOutcome::Unsolicited
        );
        assert_eq!(g.inflight_len(), 1);
        // digest mismatch from the requested peer, no alternate: reported
        assert_eq!(
            g.on_payload(1, a.digest, b"other", 0),
            PayloadOutcome::DigestMismatch
        );
        assert_eq!(g.score(1).digest_mismatch, 1);
        assert!(!g.is_known(a.digest));

        // mismatch with an alternate: retried there
        g.on_announce(1, a, 1);
        g.on_announce(3, a, 1);
        assert_eq!(
            g.on_payload(1, a.digest, b"other", 1),
            PayloadOutcome::Retry(FetchRequest {
                peer: 3,
                digest: a.digest
            })
        );
        // oversized from requested peer, no alternate left
        assert_eq!(
            g.on_payload(3, a.digest, &big, 1),
            PayloadOutcome::Oversized
        );
        assert_eq!(g.score(3).oversized, 1);
        assert_eq!(g.inflight_len(), 0);
    }

    #[test]
    fn per_peer_and_total_caps_bound_inflight_fetches() {
        let mut g = VoteFetch::new();
        for i in 0..MAX_INFLIGHT_PER_PEER {
            let a = ann(format!("p{i}").as_bytes());
            assert!(matches!(g.on_announce(1, a, 0), AnnounceOutcome::Fetch(_)));
        }
        let extra = ann(b"extra");
        assert_eq!(g.on_announce(1, extra, 0), AnnounceOutcome::Capped);
        // another peer can still fetch it
        assert!(matches!(
            g.on_announce(2, extra, 0),
            AnnounceOutcome::Fetch(_)
        ));

        let mut g = VoteFetch::new();
        let total = u64::try_from(MAX_INFLIGHT_TOTAL).unwrap_or(0);
        for i in 0..total {
            let a = ann(format!("t{i}").as_bytes());
            let peer = i / u64::try_from(MAX_INFLIGHT_PER_PEER).unwrap_or(1);
            assert!(matches!(
                g.on_announce(peer, a, 0),
                AnnounceOutcome::Fetch(_)
            ));
        }
        assert_eq!(g.inflight_len(), MAX_INFLIGHT_TOTAL);
        assert_eq!(
            g.on_announce(10_000, ann(b"overflow"), 0),
            AnnounceOutcome::Capped
        );
    }

    #[test]
    fn invalid_announcements_and_known_cache_bound() {
        let mut g = VoteFetch::new();
        let mut a = ann(b"x");
        a.scheme_id = 0;
        assert_eq!(g.on_announce(1, a, 0), AnnounceOutcome::Invalid);
        let mut a = ann(b"x");
        a.digest = B256::ZERO;
        assert_eq!(g.on_announce(1, a, 0), AnnounceOutcome::Invalid);
        for i in 0..(MAX_KNOWN_DIGESTS + 10) {
            g.mark_known(keccak256(i.to_be_bytes()));
        }
        assert_eq!(g.known.len(), MAX_KNOWN_DIGESTS);
        assert!(!g.is_known(keccak256(0u64.to_be_bytes())));
        assert!(g.is_known(keccak256(
            u64::try_from(MAX_KNOWN_DIGESTS + 9)
                .unwrap_or(u64::MAX)
                .to_be_bytes()
        )));
    }
}
