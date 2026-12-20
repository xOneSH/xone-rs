//! snap/1 serving pieces the node and the tests share: the response limits and admission bounds
//! of ADR-007 Q15 (4 sessions, 1 per peer, 16 MiB/s; a rejected request is answered empty and
//! scored `RateExceeded`, a peer that keeps going is disconnected), the bytecode answer over any
//! code source, the empty answer, and the streamed state root.
//!
//! The node serves from its retained state window (`xone-node` `services/snap.rs` over
//! `xone_sync::mdbx::snapserve`). The in-memory [`Server`] over a [`Snapshot`] is test-only
//! (feature `testkit`).

use alloy_primitives::{keccak256, Bytes, B256, B512, KECCAK256_EMPTY, U256};
use alloy_trie::{HashBuilder, Nibbles};
use std::{
    collections::{BTreeMap, HashMap},
    time::Duration,
};
use xone_state::Account;

use crate::codec::{
    AccessLists, AccountRange, ByteCodes, GetByteCodes, Message, StorageRanges, TrieNodes,
    MAX_LOOKUPS, SOFT_RESPONSE_LIMIT,
};

#[cfg(feature = "testkit")]
mod memory;
#[cfg(feature = "testkit")]
pub use memory::{BadRequest, Server, Snapshot};

/// geth `stateLookupSlack` (`handler.go:41`): a storage response may exceed `bytes` by 10 % so
/// that a contract is not split for a few bytes. Integer form of `uint64(float64(b) * 1.1)`.
pub fn hard_limit(bytes: u64) -> u64 {
    bytes.saturating_add(bytes / 10)
}

/// `ProofSet`: a node appears once, in the order it was first added.
pub fn dedup(nodes: Vec<Bytes>) -> Vec<Bytes> {
    let mut seen = std::collections::HashSet::new();
    nodes
        .into_iter()
        .filter(|n| seen.insert(n.clone()))
        .collect()
}

/// A request bound: empty is `default`, 32 bytes is the key, any other length is malformed.
pub fn bound(b: &Bytes, default: B256) -> Option<B256> {
    match b.len() {
        0 => Some(default),
        32 => Some(B256::from_slice(b)),
        _ => None,
    }
}

/// `ServiceGetByteCodesQuery` over any content-addressed code source: a bytecode request names no
/// root, so it needs no state snapshot. At most `MAX_LOOKUPS` hashes, the response stops
/// once it passes the byte budget, an unknown hash is skipped, the empty-code hash answers empty
/// code, and a code whose hash does not match its key is never sent.
pub fn byte_codes_from(req: &GetByteCodes, code: impl Fn(&B256) -> Option<Bytes>) -> ByteCodes {
    let budget = req.bytes.min(SOFT_RESPONSE_LIMIT);
    let (mut codes, mut size) = (Vec::new(), 0u64);
    for h in req.hashes.iter().take(MAX_LOOKUPS) {
        if *h == KECCAK256_EMPTY {
            codes.push(Bytes::new());
        } else if let Some(c) = code(h).filter(|c| !c.is_empty() && keccak256(c) == *h) {
            codes.push(c.clone());
            size = size.saturating_add(u64::try_from(c.len()).unwrap_or(u64::MAX));
        }
        if size > budget {
            break;
        }
    }
    ByteCodes { id: req.id, codes }
}

/// ADR-007 Q15.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub sessions: usize,
    pub per_peer: usize,
    pub bytes_per_sec: u64,
    /// Consecutive rejected requests after which the peer is disconnected.
    pub strikes: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            sessions: 4,
            per_peer: 1,
            bytes_per_sec: 16 * 1024 * 1024,
            strikes: 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    Sessions,
    PerPeer,
    Rate,
}

/// What the caller does with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handled {
    Reply(Message),
    /// Over a Q15 bound: send `reply` (empty) and score the peer `RateExceeded`.
    RateExceeded {
        reply: Message,
        why: Reject,
    },
    Disconnect,
}

/// Entries kept in the strike map before old ones go.
pub const MAX_STRIKE_PEERS: usize = 1024;
/// A strike older than this is forgotten when the map is full.
pub const STRIKE_TTL_MS: u64 = 60_000;

/// Refused requests per peer, with the time of the last one. Bounded: a peer that was refused
/// and left does not keep its entry for the life of the process.
#[derive(Debug, Default)]
struct Strikes(HashMap<B512, (u32, u64)>);

impl Strikes {
    /// Counts one refusal of `peer` and returns its count.
    fn hit(&mut self, peer: B512, now_ms: u64) -> u32 {
        if !self.0.contains_key(&peer) && self.0.len() >= MAX_STRIKE_PEERS {
            self.0
                .retain(|_, (_, last)| now_ms.saturating_sub(*last) < STRIKE_TTL_MS);
            if self.0.len() >= MAX_STRIKE_PEERS {
                if let Some(old) = self.0.iter().min_by_key(|(_, (_, l))| *l).map(|(k, _)| *k) {
                    self.0.remove(&old);
                }
            }
        }
        let e = self.0.entry(peer).or_insert((0, now_ms));
        e.0 += 1;
        e.1 = now_ms;
        e.0
    }

    fn clear(&mut self, peer: &B512) {
        self.0.remove(peer);
    }
}

/// One second of serving time costs this many seconds of the byte rate, so the serving
/// task is busy at most about 1 / (1 + WORK_WEIGHT) of the time on answers that send little.
pub const WORK_WEIGHT: i128 = 4;

/// Rate tokens one answer costs: its bytes, or [`WORK_WEIGHT`] times the byte rate for the time it
/// took, whichever is larger.
pub fn cost(sent: usize, took: Duration, bytes_per_sec: u64) -> i128 {
    let bytes = i128::try_from(sent).unwrap_or(i128::MAX);
    let work = i128::try_from(took.as_millis())
        .unwrap_or(i128::MAX)
        .saturating_mul(i128::from(bytes_per_sec))
        .saturating_mul(WORK_WEIGHT)
        / 1000;
    bytes.max(work)
}

/// The Q15 admission of snap answers: sessions, sessions per peer, a byte-rate bucket charged
/// by [`cost`], and consecutive refusals per peer ([`Limits::strikes`]). The node's snap server and
/// the test server both use this one type. No clock: `now_ms` and the serving time are arguments.
#[derive(Debug)]
pub struct Admission {
    limits: Limits,
    active: Vec<B512>,
    /// Bytes that may still be sent now; negative after a response that went over.
    tokens: i128,
    last_ms: u64,
    spent_by: Option<B512>,
    strikes: Strikes,
}

impl Admission {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            active: Vec::new(),
            tokens: i128::from(limits.bytes_per_sec),
            last_ms: 0,
            spent_by: None,
            strikes: Strikes::default(),
        }
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Rate tokens left now (negative after an answer that went over).
    pub fn tokens(&self) -> i128 {
        self.tokens
    }

    /// Sets the rate tokens, for a test that needs the bucket full or spent.
    #[cfg(feature = "testkit")]
    pub fn set_tokens(&mut self, tokens: i128) {
        self.tokens = tokens;
    }

    /// Opens a session for `peer`, or says which bound is hit. The rate is a bucket of one
    /// second of bytes that refills in proportion to `now_ms`.
    pub fn admit(&mut self, peer: B512, now_ms: u64) -> Result<(), Reject> {
        let cap = i128::from(self.limits.bytes_per_sec);
        let gained = i128::from(now_ms.saturating_sub(self.last_ms)) * cap / 1000;
        self.tokens = (self.tokens + gained).min(cap);
        self.last_ms = self.last_ms.max(now_ms);
        let mine = self.active.iter().filter(|p| **p == peer).count();
        if mine >= self.limits.per_peer {
            Err(Reject::PerPeer)
        } else if self.active.len() >= self.limits.sessions {
            Err(Reject::Sessions)
        } else if self.tokens <= 0 {
            Err(Reject::Rate)
        } else {
            self.active.push(peer);
            Ok(())
        }
    }

    /// Ends one admitted request. The rate budget pays for the bytes sent or for the serving time,
    /// whichever is larger ([`cost`]): an answer that is small but took long to compute costs
    /// [`WORK_WEIGHT`] times its share of a second of the byte rate, so a peer cannot keep the one
    /// serving task busy for free.
    pub fn release(&mut self, peer: B512, sent: usize, took: Duration) {
        if let Some(i) = self.active.iter().position(|p| *p == peer) {
            self.active.swap_remove(i);
        }
        self.tokens = self
            .tokens
            .saturating_sub(cost(sent, took, self.limits.bytes_per_sec));
        if self.tokens <= 0 {
            self.spent_by = Some(peer);
        }
    }

    /// Admission of one snap message. `None`: admitted, the caller answers and then calls
    /// [`Admission::release`]. `Some`: a response message (unsolicited, [`Handled::Disconnect`]),
    /// or a refusal: an empty answer scored `RateExceeded`, or [`Handled::Disconnect`] after more
    /// than [`Limits::strikes`] refusals in a row. A [`Reject::Rate`] refusal strikes only the peer
    /// whose answer spent the shared bucket.
    pub fn check(&mut self, peer: B512, now_ms: u64, msg: &Message) -> Option<Handled> {
        let Some(empty) = empty_reply(msg) else {
            return Some(Handled::Disconnect);
        };
        if let Err(why) = self.admit(peer, now_ms) {
            if why == Reject::Rate && self.spent_by != Some(peer) {
                return Some(Handled::RateExceeded { reply: empty, why });
            }
            let n = self.strikes.hit(peer, now_ms);
            return Some(if n > self.limits.strikes {
                self.strikes.clear(&peer);
                Handled::Disconnect
            } else {
                Handled::RateExceeded { reply: empty, why }
            });
        }
        self.strikes.clear(&peer);
        None
    }
}

/// The empty answer to a request (`None` for a response): what a node sends for a root it does not
/// hold, as geth does.
pub fn empty_reply(req: &Message) -> Option<Message> {
    let id = req.id();
    Some(match req {
        Message::GetAccountRange(_) => Message::AccountRange(AccountRange {
            id,
            accounts: vec![],
            proof: vec![],
        }),
        Message::GetStorageRanges(_) => Message::StorageRanges(StorageRanges {
            id,
            slots: vec![],
            proof: vec![],
        }),
        Message::GetByteCodes(_) => Message::ByteCodes(ByteCodes { id, codes: vec![] }),
        Message::GetTrieNodes(_) => Message::TrieNodes(TrieNodes { id, nodes: vec![] }),
        Message::GetAccessLists(r) => Message::AccessLists(AccessLists {
            id,
            lists: vec![Bytes::new(); r.hashes.len()],
        }),
        _ => return None,
    })
}

/// The root of leaves that arrive in ascending key order, in O(depth) memory: the builder
/// hashes and drops a subtree as soon as the stream has moved past it (xOneGo `16f60a4f`: an
/// in-memory trie of 100 M slots was killed for memory after a good download).
fn stream_root(leaves: impl Iterator<Item = (B256, Vec<u8>)>) -> B256 {
    let mut hb = HashBuilder::default();
    for (k, v) in leaves {
        hb.add_leaf(Nibbles::unpack(k), &v);
    }
    hb.root()
}

/// The state root of hashed accounts and storage, streamed: for tests and for the final check of
/// a download. A zero slot is absent.
pub fn hashed_root(
    accounts: &BTreeMap<B256, Account>,
    storage: &BTreeMap<B256, BTreeMap<B256, U256>>,
) -> B256 {
    stream_root(accounts.iter().map(|(h, a)| {
        let mut a = a.clone();
        a.storage_root = stream_root(
            storage
                .get(h)
                .into_iter()
                .flatten()
                .filter(|(_, v)| !v.is_zero())
                .map(|(k, v)| (*k, alloy_rlp::encode(v))),
        );
        (*h, a.rlp())
    }))
}

#[cfg(test)]
mod bytecode_tests {
    use super::*;

    #[test]
    fn bytecodes_need_no_root_and_are_hash_checked() {
        let good = Bytes::from_static(&[0x60, 0x00]);
        let gh = keccak256(&good);
        let liar = B256::repeat_byte(3);
        let req = GetByteCodes {
            id: 7,
            hashes: vec![gh, KECCAK256_EMPTY, B256::repeat_byte(9), liar],
            bytes: 1 << 20,
        };
        let r = byte_codes_from(&req, |h| {
            if *h == gh || *h == liar {
                Some(good.clone())
            } else {
                None
            }
        });
        assert_eq!(r.id, 7);
        assert_eq!(r.codes, vec![good, Bytes::new()]);
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use crate::codec::GetByteCodes;

    fn peer(i: u64) -> B512 {
        let mut k = [0u8; 64];
        k[..8].copy_from_slice(&i.to_be_bytes());
        B512::from(k)
    }

    fn req() -> Message {
        Message::GetByteCodes(GetByteCodes {
            id: 1,
            hashes: vec![],
            bytes: 1,
        })
    }

    /// an empty answer that took a second costs WORK_WEIGHT seconds of the byte rate; a
    /// fast answer of many bytes costs its bytes; a fast empty answer costs almost nothing.
    #[test]
    fn audit_sec1295_slow_small_answers_pay_for_serving_time() {
        let rate = 16 * 1024 * 1024u64;
        let r = i128::from(rate);
        assert_eq!(cost(10, Duration::from_secs(1), rate), r * WORK_WEIGHT);
        assert_eq!(
            cost(0, Duration::from_millis(250), rate),
            r * WORK_WEIGHT / 4
        );
        assert_eq!(cost(1_000_000, Duration::ZERO, rate), 1_000_000);
        assert_eq!(cost(0, Duration::ZERO, rate), 0);
        // the full budget of one second refills in one second, so one second of work locks the
        // server out of new requests for WORK_WEIGHT seconds less the one it already holds
        assert!(cost(0, Duration::from_secs(1), rate) > r);
        assert!(cost(usize::MAX, Duration::MAX, u64::MAX) > 0);
    }

    /// release charges bytes for a fast answer and serving time for a slow small one.
    #[test]
    fn release_charges_bytes_or_serving_time() {
        let limits = Limits::default();
        let full = i128::from(limits.bytes_per_sec);
        let mut a = Admission::new(limits);
        a.admit(peer(1), 0).unwrap();
        a.release(peer(1), 1000, Duration::ZERO);
        assert_eq!(a.tokens(), full - 1000);
        // a refill of one second fills the bucket again, no more
        a.admit(peer(1), 1000).unwrap();
        assert_eq!(a.tokens(), full);
        a.release(peer(1), 0, Duration::from_millis(500));
        assert_eq!(a.tokens(), full - full * WORK_WEIGHT / 2);
        // spent: the next request is refused for the rate until time has passed
        assert_eq!(a.admit(peer(2), 1000), Err(Reject::Rate));
    }

    /// sessions and sessions per peer are bounded, and a release frees the session.
    #[test]
    fn sessions_are_bounded() {
        let mut a = Admission::new(Limits::default());
        a.admit(peer(1), 0).unwrap();
        assert_eq!(a.admit(peer(1), 0), Err(Reject::PerPeer));
        for i in 2..=4 {
            a.admit(peer(i), 0).unwrap();
        }
        assert_eq!(a.admit(peer(5), 0), Err(Reject::Sessions));
        a.release(peer(1), 0, Duration::ZERO);
        a.admit(peer(5), 0).unwrap();
    }

    /// a refused peer gets empty answers, then is disconnected after `strikes` refusals in a row;
    /// a response message is a disconnect; an admitted request clears the strikes.
    #[test]
    fn refusals_strike_then_disconnect() {
        let mut a = Admission::new(Limits {
            sessions: 0,
            ..Limits::default()
        });
        for _ in 0..3 {
            assert!(matches!(
                a.check(peer(1), 0, &req()),
                Some(Handled::RateExceeded {
                    why: Reject::Sessions,
                    ..
                })
            ));
        }
        assert_eq!(a.check(peer(1), 0, &req()), Some(Handled::Disconnect));
        // the count starts again after the disconnect
        assert!(matches!(
            a.check(peer(1), 0, &req()),
            Some(Handled::RateExceeded { .. })
        ));
        let answer = Message::ByteCodes(ByteCodes {
            id: 1,
            codes: vec![],
        });
        assert_eq!(a.check(peer(2), 0, &answer), Some(Handled::Disconnect));

        let mut b = Admission::new(Limits::default());
        b.strikes.hit(peer(1), 0);
        assert_eq!(b.check(peer(1), 0, &req()), None);
        assert!(b.strikes.0.is_empty());
    }

    /// peers refused once and gone do not grow the map without bound; counts still add up; when
    /// the map is full, strikes older than the TTL go first.
    #[test]
    fn strikes_count_and_stay_bounded() {
        let mut s = Strikes::default();
        let a = B512::repeat_byte(1);
        assert_eq!(s.hit(a, 0), 1);
        assert_eq!(s.hit(a, 1), 2);
        s.clear(&a);
        assert_eq!(s.hit(a, 2), 1);
        for i in 0..5000u64 {
            s.hit(peer(i), 10 + i);
            assert!(s.0.len() <= MAX_STRIKE_PEERS);
        }
        // a later peer after the TTL still fits, and every stale entry is gone
        s.hit(B512::repeat_byte(9), 10_000 + STRIKE_TTL_MS);
        assert!(s.0.len() <= MAX_STRIKE_PEERS);
        assert_eq!(s.0.len(), 1);
    }

    /// HUNT H70: the rate bucket is shared by all peers. Peer A's one slow (1 s) answer leaves the
    /// bucket about 3 s negative; peer B's refusals in that window are not B's doing, so B is
    /// answered empty and never disconnected. A, which spent the bucket, still is.
    #[test]
    fn hunt_h70_one_peers_slow_answer_does_not_disconnect_another_peer() {
        let mut a = Admission::new(Limits::default());
        assert_eq!(a.check(peer(1), 0, &req()), None);
        a.release(peer(1), 0, Duration::from_secs(1));
        assert!(a.tokens() < 0);
        for _ in 0..8 {
            assert!(
                matches!(
                    a.check(peer(2), 1000, &req()),
                    Some(Handled::RateExceeded {
                        why: Reject::Rate,
                        ..
                    })
                ),
                "peer B was struck for peer A's spending of the shared bucket"
            );
        }
        for _ in 0..3 {
            assert!(matches!(
                a.check(peer(1), 1000, &req()),
                Some(Handled::RateExceeded { .. })
            ));
        }
        assert_eq!(a.check(peer(1), 1000, &req()), Some(Handled::Disconnect));
    }
}
