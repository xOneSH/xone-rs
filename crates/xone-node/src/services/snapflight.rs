//! Who gets which snap request: the queue, the one request each peer has in
//! flight, the deadline of each, and what a timeout, a lost peer or an empty answer does to the
//! request. Like geth's snap syncer, every idle peer is given a request at once and is given the next
//! one as soon as it answers; a peer is sized and timed by what it has shown ([`Rates`]).
//!
//! No socket and no clock here: [`Sched::assign`] says what to send, the driver sends it and feeds
//! back what arrives ([`Sched::reply`]), what is lost ([`Sched::lost`]) and the time
//! ([`Sched::expire`]). A request that timed out, or went to a peer that left or has no data, goes
//! to another peer; nothing the others delivered is lost, and a request that nobody can serve is
//! handed back with the reason.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::{Duration, Instant},
};

use alloy_primitives::B256;
use xone_net::rlpx::PeerId;
use xone_snap::{client::PeerError, codec::Message as Snap, rate::Rates};

/// A peer that timed out is not given a request for this long while another peer can take it.
pub const BENCH: Duration = Duration::from_secs(20);
/// Times one request is handed to another peer before its failure is returned.
const MAX_TRIES: u32 = 6;
/// Timeouts of one xOne request on one peer after which that peer is not given it again: an
/// xpre peer that is silent for a request twice is not asked a third time, so a lone silent xpre peer
/// fails the request in two timeouts, not [`MAX_TRIES`], and the gap pool can use its RPC. The state
/// download (not xOne) keeps [`MAX_TRIES`].
const PEER_TIMEOUTS: usize = 2;
/// Request ids remembered for [`Sched::peer_of`].
const SERVED: usize = 256;
/// The first wait after an empty answer from a peer that already served the root (a busy server
/// refuses with an empty answer: `xone_snap::server::Admission`); it doubles up to [`REFUSAL_MAX_WAIT`].
pub const REFUSAL_WAIT: Duration = Duration::from_secs(1);
pub const REFUSAL_MAX_WAIT: Duration = Duration::from_secs(30);
/// Empty answers in a row from a peer that served the root before it counts as without the root
/// (about two minutes of waits): a peer that answers empty forever does not stall the sync.
pub const MAX_REFUSALS: u32 = 8;

/// What the scheduler needs to know of a connected peer.
#[derive(Debug, Clone, Copy)]
pub struct Cand {
    pub id: PeerId,
    pub snap1: bool,
    pub snap2: bool,
    pub xpre: bool,
    /// Bad answers so far: of equal speed, the peer with fewer goes first.
    pub faults: u32,
}

impl Cand {
    /// May `req` go to this peer? State requests to any snap peer (an xOne request only to an xpre
    /// peer), trie nodes only to a snap/1 one (EIP-8189 removes them from snap/2), access lists only
    /// to a snap/2 one.
    fn serves(&self, req: &Snap, xone: bool) -> bool {
        match req {
            Snap::GetAccessLists(_) => self.snap2,
            Snap::GetTrieNodes(_) => self.snap1 && !self.snap2 && (!xone || self.xpre),
            _ => (self.snap1 || self.snap2) && (!xone || self.xpre),
        }
    }
}

#[derive(Debug, Clone)]
struct Job {
    req: Snap,
    xone: bool,
    /// Peers that already failed it.
    avoid: Vec<PeerId>,
    tries: u32,
    /// Peers it timed out on, once per timeout.
    timeouts: Vec<PeerId>,
}

impl Job {
    /// An xOne request that timed out [`PEER_TIMEOUTS`] times on `peer`.
    fn spent(&self, peer: &PeerId) -> bool {
        self.xone && self.timeouts.iter().filter(|p| *p == peer).count() >= PEER_TIMEOUTS
    }
}

struct Fly {
    job: Job,
    sent: Instant,
    deadline: Instant,
}

/// What happened, for the log.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub timeouts: u64,
    pub reassigned: u64,
    pub no_data: u64,
    /// Empty answers of a peer that served the root, waited out and asked again.
    pub refused: u64,
}

#[derive(Default)]
pub struct Sched {
    queue: VecDeque<Job>,
    flying: HashMap<PeerId, Fly>,
    done: VecDeque<(u64, Result<Snap, PeerError>)>,
    rates: Rates<PeerId>,
    /// Peers that answered "no data" for a root: not asked for that root again.
    no_data: HashSet<(PeerId, B256)>,
    /// Peers that served data at a root in this run: an empty answer from them at that root is a
    /// refusal of a busy server, not a missing root.
    proven: HashSet<(PeerId, B256)>,
    /// Refusals in a row per peer, the time before which the peer is not asked again, and the
    /// root they were for: only an answer at that root ends the run.
    refused: HashMap<PeerId, (u32, Instant, Option<B256>)>,
    benched: HashMap<PeerId, Instant>,
    served: VecDeque<(u64, PeerId)>,
    pub stats: Stats,
}

impl Sched {
    pub fn submit(&mut self, req: Snap, xone: bool) {
        self.queue.push_back(Job {
            req,
            xone,
            avoid: Vec::new(),
            tries: 0,
            timeouts: Vec::new(),
        });
    }

    /// Nothing queued, in flight or waiting to be collected.
    pub fn is_idle(&self) -> bool {
        self.queue.is_empty() && self.flying.is_empty() && self.done.is_empty()
    }

    pub fn has_flying(&self) -> bool {
        !self.flying.is_empty()
    }

    /// The end of the soonest wait of a refusing peer still ahead of `now`, while work is queued.
    pub fn next_wake(&self, now: Instant) -> Option<Instant> {
        if self.queue.is_empty() {
            return None;
        }
        self.refused
            .values()
            .map(|r| r.1)
            .filter(|t| *t > now)
            .min()
    }

    /// The next finished request.
    pub fn pop_done(&mut self) -> Option<(u64, Result<Snap, PeerError>)> {
        self.done.pop_front()
    }

    /// Drops everything queued or in flight; answers that come later are not matched.
    pub fn cancel(&mut self) {
        self.queue.clear();
        self.flying.clear();
        self.done.clear();
    }

    /// The request `peer` has in flight.
    pub fn request_of(&self, peer: &PeerId) -> Option<&Snap> {
        self.flying.get(peer).map(|f| &f.job.req)
    }

    /// The peers with a request in flight.
    pub fn flying_peers(&self) -> Vec<PeerId> {
        self.flying.keys().copied().collect()
    }

    /// `peer` takes no request but as a last resort for [`BENCH`] from `now`.
    pub fn bench(&mut self, peer: PeerId, now: Instant) {
        self.benched.insert(peer, now + BENCH);
    }

    /// Finishes every queued request that nobody took.
    /// Finish request `id` with `why` without sending it (a root known to be gone).
    pub fn refuse(&mut self, id: u64, why: PeerError) {
        self.done.push_back((id, Err(why)));
    }

    pub fn fail_queued(&mut self, why: PeerError) {
        while let Some(j) = self.queue.pop_front() {
            self.done.push_back((j.req.id(), Err(why.clone())));
        }
    }

    /// Finishes every request, queued or in flight (the network is gone).
    pub fn fail_all(&mut self, why: PeerError) {
        self.fail_queued(why.clone());
        for (_, f) in self.flying.drain() {
            self.done.push_back((f.job.req.id(), Err(why.clone())));
        }
    }

    /// The peer that served (or last had) request `id`.
    pub fn peer_of(&self, id: u64) -> Option<PeerId> {
        self.served
            .iter()
            .rev()
            .find(|(i, _)| *i == id)
            .map(|(_, p)| *p)
    }

    /// Peers in `peers` that can be asked for `root` (all when `None`): how many requests are
    /// worth keeping in flight.
    pub fn usable(&self, peers: &[Cand], root: Option<B256>) -> usize {
        peers
            .iter()
            .filter(|c| (c.snap1 || c.snap2) && !self.excluded(&c.id, root))
            .count()
    }

    fn excluded(&self, peer: &PeerId, root: Option<B256>) -> bool {
        root.is_some_and(|r| self.no_data.contains(&(*peer, r)))
    }

    fn note(&mut self, id: u64, peer: PeerId) {
        if self.served.len() >= SERVED {
            self.served.pop_front();
        }
        self.served.push_back((id, peer));
    }

    /// The soonest deadline in flight.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.flying.values().map(|f| f.deadline).min()
    }

    /// Gives every queued request to an idle peer that can take it, the fastest first, and returns
    /// what to send, each request capped to what that peer carries. A request no peer can ever serve
    /// is finished with the reason.
    pub fn assign(&mut self, now: Instant, peers: &[Cand]) -> Vec<(PeerId, Snap)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.queue.len() {
            let job = &self.queue[i];
            let root = job.req.root();
            // peers that could serve it at all, busy or not
            let able: Vec<&Cand> = peers
                .iter()
                .filter(|c| c.serves(&job.req, job.xone) && !self.excluded(&c.id, root))
                .collect();
            if able.is_empty() {
                // nobody has the root's data, or the kind of peer it needs does not exist: unavailable
                let why = if (root.is_some() && self.any_no_data(peers, root))
                    || matches!(job.req, Snap::GetAccessLists(_) | Snap::GetTrieNodes(_))
                {
                    PeerError::Unavailable
                } else {
                    PeerError::Disconnected
                };
                if let Some(j) = self.queue.remove(i) {
                    self.done.push_back((j.req.id(), Err(why)));
                }
                continue;
            }
            // an xpre peer that was silent for this xOne request twice is not asked a third time
            let able: Vec<&Cand> = able.into_iter().filter(|c| !job.spent(&c.id)).collect();
            if able.is_empty() {
                if let Some(j) = self.queue.remove(i) {
                    self.done.push_back((j.req.id(), Err(PeerError::Timeout)));
                }
                continue;
            }
            // every peer that could serve it failed it already: they may have recovered
            if able.iter().all(|c| job.avoid.contains(&c.id)) {
                self.queue[i].avoid.clear();
            }
            let job = &self.queue[i];
            let idle = |c: &&&Cand| {
                !self.flying.contains_key(&c.id)
                    && !job.avoid.contains(&c.id)
                    && self.refused.get(&c.id).is_none_or(|r| r.1 <= now)
            };
            let rested = |c: &&&Cand| self.benched.get(&c.id).is_none_or(|t| *t <= now);
            // a benched peer takes a request only when no peer that did not fail it could, busy or not
            let any_rested = able
                .iter()
                .any(|c| rested(&c) && !job.avoid.contains(&c.id));
            let pick = able
                .iter()
                .filter(idle)
                .filter(|c| rested(c) || !any_rested)
                .min_by_key(|c| (c.faults, std::cmp::Reverse(self.rates.speed(&c.id)), c.id))
                .map(|c| c.id);
            let Some(peer) = pick else {
                i += 1;
                continue;
            };
            let Some(job) = self.queue.remove(i) else {
                continue;
            };
            let req = job.req.clone().capped(self.rates.size(&peer));
            self.note(req.id(), peer);
            self.flying.insert(
                peer,
                Fly {
                    deadline: now + self.rates.timeout(&peer),
                    sent: now,
                    job,
                },
            );
            out.push((peer, req));
        }
        out
    }

    fn served_before(&self, peer: &PeerId, root: Option<B256>) -> bool {
        match root {
            Some(r) => self.proven.contains(&(*peer, r)),
            None => self.proven.iter().any(|(p, _)| p == peer),
        }
    }

    fn any_no_data(&self, peers: &[Cand], root: Option<B256>) -> bool {
        peers.iter().any(|c| self.excluded(&c.id, root))
    }

    /// An answer from `peer`, `bytes` long on the wire. `false` when it answers nothing in flight.
    pub fn reply(
        &mut self,
        peer: PeerId,
        now: Instant,
        msg: Snap,
        bytes: usize,
        peers: &[Cand],
    ) -> bool {
        let Some(f) = self.flying.get(&peer) else {
            return false;
        };
        if f.job.req.id() != msg.id() {
            return false;
        }
        let Some(Fly { mut job, sent, .. }) = self.flying.remove(&peer) else {
            return false;
        };
        self.rates.update(
            peer,
            now.saturating_duration_since(sent),
            u64::try_from(bytes).unwrap_or(0),
        );
        let root = job.req.root();
        if !msg.is_no_data() {
            // data at another root (bytecodes name none) says nothing about this root: a peer
            // that dropped it keeps refusing it while it serves codes
            if self.refused.get(&peer).is_none_or(|x| x.2 == root) {
                self.refused.remove(&peer);
            }
            if let Some(r) = root {
                self.proven.insert((peer, r));
            }
        } else if self.served_before(&peer, root) {
            // the peer served this root (bytecodes name none: any root): a busy server's
            // refusal; wait and ask it again
            let n = self
                .refused
                .get(&peer)
                .filter(|x| x.2 == root)
                .map_or(0, |x| x.0)
                + 1;
            if n <= MAX_REFUSALS {
                let wait = REFUSAL_WAIT
                    .saturating_mul(1 << (n - 1).min(5))
                    .min(REFUSAL_MAX_WAIT);
                self.refused.insert(peer, (n, now + wait, root));
                self.stats.refused += 1;
                self.queue.push_front(job);
                return true;
            }
            self.refused.remove(&peer);
            if let Some(r) = root {
                self.proven.remove(&(peer, r));
            }
        }
        if msg.is_no_data() {
            self.stats.no_data += 1;
            if let Some(r) = root {
                self.no_data.insert((peer, r));
            }
            // another peer may have it; only when none is left does the empty answer stand
            let other = job.tries + 1 < MAX_TRIES
                && peers.iter().any(|c| {
                    c.id != peer
                        && c.serves(&job.req, job.xone)
                        && !self.excluded(&c.id, job.req.root())
                        && !job.avoid.contains(&c.id)
                });
            if other {
                job.tries += 1;
                job.avoid.push(peer);
                self.stats.reassigned += 1;
                self.queue.push_front(job);
                return true;
            }
        }
        self.done.push_back((msg.id(), Ok(msg)));
        true
    }

    /// `peer` left, or could not be written to: its request goes to another peer.
    pub fn lost(&mut self, peer: &PeerId) {
        self.rates.forget(peer);
        self.benched.remove(peer);
        self.refused.remove(peer);
        if let Some(Fly { job, .. }) = self.flying.remove(peer) {
            self.retry(job, *peer, PeerError::Disconnected);
        }
    }

    /// Requests past their deadline: each peer is slowed and benched, its request handed to another
    /// peer. Returns the peers that timed out (the driver counts them as faulty).
    pub fn expire(&mut self, now: Instant) -> Vec<PeerId> {
        let late: Vec<PeerId> = self
            .flying
            .iter()
            .filter(|(_, f)| f.deadline <= now)
            .map(|(p, _)| *p)
            .collect();
        for p in &late {
            let Some(Fly { mut job, .. }) = self.flying.remove(p) else {
                continue;
            };
            job.timeouts.push(*p);
            self.stats.timeouts += 1;
            self.rates.slow(*p);
            self.benched.insert(*p, now + BENCH);
            self.retry(job, *p, PeerError::Timeout);
        }
        late
    }

    fn retry(&mut self, mut job: Job, from: PeerId, why: PeerError) {
        job.tries += 1;
        if job.tries >= MAX_TRIES {
            self.done.push_back((job.req.id(), Err(why)));
            return;
        }
        job.avoid.push(from);
        self.stats.reassigned += 1;
        self.queue.push_front(job);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xone_snap::codec::{
        AccountRange, GetAccountRange, GetByteCodes, GetStorageRanges, GetTrieNodes, TrieNodes,
    };

    fn id(n: u8) -> PeerId {
        PeerId::repeat_byte(n)
    }

    fn peer(n: u8) -> Cand {
        Cand {
            id: id(n),
            snap1: true,
            snap2: false,
            xpre: false,
            faults: 0,
        }
    }

    const ROOT: B256 = B256::repeat_byte(7);

    fn storage(n: u64) -> Snap {
        Snap::GetStorageRanges(GetStorageRanges {
            id: n,
            root: ROOT,
            accounts: vec![B256::repeat_byte(n as u8)],
            origin: Default::default(),
            limit: Default::default(),
            bytes: 512 * 1024,
        })
    }

    fn range(n: u64) -> Snap {
        Snap::GetAccountRange(GetAccountRange {
            id: n,
            root: ROOT,
            origin: B256::ZERO,
            limit: B256::repeat_byte(0xff),
            bytes: 512 * 1024,
        })
    }

    fn answer(n: u64) -> Snap {
        Snap::AccountRange(AccountRange {
            id: n,
            accounts: vec![xone_snap::codec::AccountData {
                hash: B256::ZERO,
                body: vec![0xc0].into(),
            }],
            proof: vec![],
        })
    }

    fn empty(n: u64) -> Snap {
        Snap::AccountRange(AccountRange {
            id: n,
            accounts: vec![],
            proof: vec![],
        })
    }

    #[test]
    fn a_refused_request_is_done_with_its_reason_and_never_sent() {
        let mut s = Sched::default();
        s.refuse(9, PeerError::Unavailable);
        assert!(s.assign(Instant::now(), &[peer(1)]).is_empty());
        assert_eq!(s.pop_done(), Some((9, Err(PeerError::Unavailable))));
        assert!(s.is_idle());
    }

    #[test]
    fn requests_go_to_distinct_idle_peers_and_the_next_one_goes_to_the_peer_that_answered() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2), peer(3)];
        for n in 1..=5 {
            s.submit(storage(n), false);
        }
        let sent = s.assign(now, &peers);
        let to: HashSet<_> = sent.iter().map(|(p, _)| *p).collect();
        assert_eq!((sent.len(), to.len()), (3, 3), "one request per peer");
        // peer 2 answers: it is given the next queued request, the others keep theirs
        let (p, req) = sent[1].clone();
        assert!(s.reply(
            p,
            now + Duration::from_millis(100),
            answer(req.id()),
            1000,
            &peers
        ));
        assert_eq!(s.pop_done().map(|(i, _)| i), Some(req.id()));
        let next = s.assign(now + Duration::from_millis(100), &peers);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].0, p);
        // an answer that matches nothing in flight is not taken
        assert!(!s.reply(id(9), now, answer(1), 10, &peers));
        assert!(!s.reply(id(1), now, answer(99), 10, &peers));
    }

    #[test]
    fn a_timeout_hands_the_request_to_another_peer_and_keeps_what_the_others_delivered() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        s.submit(storage(1), false);
        s.submit(storage(2), false);
        let sent = s.assign(now, &peers);
        let slow = sent
            .iter()
            .find(|(_, r)| r.id() == 1)
            .map(|(p, _)| *p)
            .unwrap();
        let fast = sent
            .iter()
            .find(|(_, r)| r.id() == 2)
            .map(|(p, _)| *p)
            .unwrap();
        // the fast peer answers its request in 1 s; the other stays silent
        let t1 = now + Duration::from_secs(1);
        assert!(s.reply(fast, t1, answer(2), 1000, &peers));
        assert!(s.expire(t1).is_empty());
        let t2 = now + Duration::from_secs(16);
        assert_eq!(s.expire(t2), vec![slow]);
        assert_eq!(s.stats.timeouts, 1);
        // the delivered answer is still there, and the late peer's request is re-sent to the fast peer
        assert_eq!(s.pop_done().map(|(i, _)| i), Some(2));
        assert!(
            s.pop_done().is_none(),
            "a timeout of one peer is not a failure of the request"
        );
        let again = s.assign(t2, &peers);
        assert_eq!(again.len(), 1);
        assert_eq!((again[0].0, again[0].1.id()), (fast, 1));
        assert_eq!(s.stats.reassigned, 1);
        assert!(s.reply(
            fast,
            t2 + Duration::from_millis(50),
            answer(1),
            1000,
            &peers
        ));
        assert_eq!(s.pop_done().map(|(i, r)| (i, r.is_ok())), Some((1, true)));
    }

    #[test]
    fn a_peer_that_timed_out_rests_while_another_can_take_the_work() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        s.submit(storage(1), false);
        let sent = s.assign(now, &peers);
        let late = sent[0].0;
        s.expire(now + Duration::from_secs(16));
        // a new request goes to the other peer, not the benched one
        let t = now + Duration::from_secs(17);
        s.submit(storage(2), false);
        let to: Vec<_> = s.assign(t, &peers).iter().map(|(p, _)| *p).collect();
        assert!(!to.contains(&late) || to.len() == 2);
        assert!(to.iter().any(|p| *p != late));
        // alone, the benched peer is used (a source with one peer still works)
        let mut one = Sched::default();
        one.submit(storage(1), false);
        one.assign(now, &[peer(1)]);
        one.expire(now + Duration::from_secs(16));
        let again = one.assign(now + Duration::from_secs(17), &[peer(1)]);
        assert_eq!(again.len(), 1, "the only peer is asked again");
    }

    #[test]
    fn a_request_nobody_answers_is_returned_as_a_timeout_after_its_tries() {
        let (mut s, mut now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        s.submit(storage(1), false);
        for _ in 0..MAX_TRIES {
            assert!(s.pop_done().is_none());
            let sent = s.assign(now, &peers);
            assert_eq!(sent.len(), 1);
            now += Duration::from_secs(16);
            s.expire(now);
        }
        assert_eq!(s.pop_done(), Some((1, Err(PeerError::Timeout))));
        assert!(s.is_idle());
    }

    /// the only peer that can serve an xOne request is silent. The request fails after two
    /// timeouts on it (30 s), not six (90 s), so the gap pool can go to its RPC.
    #[test]
    fn a_lone_silent_peer_fails_the_request_after_two_timeouts() {
        let (mut s, mut now) = (Sched::default(), Instant::now());
        let mut x = peer(1);
        x.xpre = true;
        let peers = [x, peer(2)];
        s.submit(storage(1), true);
        for _ in 0..PEER_TIMEOUTS {
            assert!(s.pop_done().is_none());
            let sent = s.assign(now, &peers);
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].0, id(1));
            now += Duration::from_secs(16);
            assert_eq!(s.expire(now), vec![id(1)]);
        }
        assert!(s.assign(now, &peers).is_empty());
        assert_eq!(s.pop_done(), Some((1, Err(PeerError::Timeout))));
        assert!(s.is_idle());
    }

    proptest::proptest! {
        /// A scripted fake peer set that never answers (`xpre` xpre peers, `plain` others). An xOne
        /// request ends in a timeout after at most `PEER_TIMEOUTS` asks of each xpre peer and no ask
        /// of another; a state request ends after `MAX_TRIES` asks.
        #[test]
        fn a_silent_peer_set_ends_every_request_within_its_ask_bounds(
            xpre in 1u8..5,
            plain in 0u8..4,
            xone in proptest::prelude::any::<bool>(),
        ) {
            let (mut s, mut now) = (Sched::default(), Instant::now());
            let peers: Vec<Cand> = (0..xpre + plain)
                .map(|i| Cand { xpre: i < xpre, ..peer(i + 1) })
                .collect();
            s.submit(storage(1), xone);
            let mut asks: HashMap<PeerId, usize> = HashMap::new();
            for _ in 0..50 {
                for (p, _) in s.assign(now, &peers) {
                    *asks.entry(p).or_default() += 1;
                }
                now += Duration::from_secs(16);
                s.expire(now);
                if s.is_idle() {
                    break;
                }
            }
            proptest::prop_assert_eq!(s.pop_done(), Some((1, Err(PeerError::Timeout))));
            let total: usize = asks.values().sum();
            if xone {
                proptest::prop_assert!(asks.iter().all(|(p, n)| *n <= PEER_TIMEOUTS && p.0[0] <= xpre));
                proptest::prop_assert_eq!(total, (xpre as usize * PEER_TIMEOUTS).min(MAX_TRIES as usize));
            } else {
                proptest::prop_assert_eq!(total, MAX_TRIES as usize);
            }
        }
    }

    /// A peer that timed out once still gets the request again when no other peer can take it: a
    /// slow answer is not a lost one.
    #[test]
    fn a_peer_that_timed_out_once_is_asked_again_and_its_answer_counts() {
        let (mut s, mut now) = (Sched::default(), Instant::now());
        let peers = [peer(1)];
        s.submit(storage(1), false);
        assert_eq!(s.assign(now, &peers).len(), 1);
        now += Duration::from_secs(16);
        s.expire(now);
        let sent = s.assign(now, &peers);
        assert_eq!(sent.len(), 1);
        assert!(s.reply(id(1), now, answer(1), 100, &peers));
        assert!(matches!(s.pop_done(), Some((1, Ok(_)))));
    }

    #[test]
    fn a_lost_peer_gives_its_request_to_another() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        s.submit(storage(1), false);
        let sent = s.assign(now, &peers);
        let gone = sent[0].0;
        s.lost(&gone);
        let left: Vec<Cand> = peers.iter().copied().filter(|c| c.id != gone).collect();
        let again = s.assign(now, &left);
        assert_eq!(again.len(), 1);
        assert_ne!(again[0].0, gone);
        // the last peer lost: the request fails with the reason
        s.lost(&again[0].0);
        assert!(s.assign(now, &[]).is_empty());
        assert_eq!(s.pop_done(), Some((1, Err(PeerError::Disconnected))));
    }

    #[test]
    fn a_peer_with_no_data_for_a_root_is_not_asked_for_it_again() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1), peer(2)];
        s.submit(range(1), false);
        let sent = s.assign(now, &peers);
        let (bare, req) = sent[0].clone();
        // the empty answer is not surfaced: the other peer is asked
        assert!(s.reply(bare, now, empty(req.id()), 100, &peers));
        assert!(s.pop_done().is_none());
        let again = s.assign(now, &peers);
        assert_eq!(again.len(), 1);
        assert_ne!(again[0].0, bare);
        assert!(s.reply(again[0].0, now, answer(1), 100, &peers));
        // and not for the next request of the same root either
        s.submit(range(2), false);
        s.submit(storage(3), false);
        let sent = s.assign(now, &peers);
        assert!(sent.iter().all(|(p, _)| *p != bare));
        assert_eq!(s.stats.no_data, 1);
        // another root is another matter
        let mut other = range(4);
        if let Snap::GetAccountRange(r) = &mut other {
            r.root = B256::repeat_byte(9);
        }
        s.submit(other, false);
        assert_eq!(s.usable(&peers, Some(ROOT)), 1);
        assert_eq!(s.usable(&peers, Some(B256::repeat_byte(9))), 2);
    }

    #[test]
    fn an_empty_answer_of_a_peer_that_served_the_root_is_waited_out_and_asked_again() {
        let (mut s, t0) = (Sched::default(), Instant::now());
        let (one, two) = ([peer(1)], [peer(1), peer(2)]);
        s.submit(range(1), false);
        let sent = s.assign(t0, &one);
        assert!(s.reply(sent[0].0, t0, answer(1), 100, &one));
        assert!(s.pop_done().is_some());
        // busy: the refusal is not surfaced and the peer is not asked before its wait ends
        s.submit(range(2), false);
        let sent = s.assign(t0, &one);
        assert!(s.reply(sent[0].0, t0, empty(2), 100, &one));
        assert!(s.pop_done().is_none());
        assert_eq!(s.next_wake(t0), Some(t0 + REFUSAL_WAIT));
        assert!(s.assign(t0, &one).is_empty());
        // another peer takes the work meanwhile
        assert_eq!(s.assign(t0, &two)[0].0, id(2));
        s.cancel();
        // the waits double: 1 s, then 2 s
        s.submit(range(3), false);
        let t1 = t0 + REFUSAL_WAIT;
        let sent = s.assign(t1, &one);
        assert!(s.reply(sent[0].0, t1, empty(3), 100, &one));
        assert_eq!(s.next_wake(t1), Some(t1 + 2 * REFUSAL_WAIT));
        let t2 = t1 + 2 * REFUSAL_WAIT;
        let sent = s.assign(t2, &one);
        assert!(s.reply(sent[0].0, t2, answer(3), 100, &one));
        assert_eq!(s.pop_done().map(|(i, r)| (i, r.is_ok())), Some((3, true)));
        assert_eq!((s.stats.refused, s.stats.no_data), (2, 0));
        assert_eq!(s.usable(&one, Some(ROOT)), 1);
    }

    #[test]
    fn a_peer_that_served_the_root_and_then_answers_empty_forever_gives_up_after_bounded_waits() {
        let (mut s, mut now) = (Sched::default(), Instant::now());
        let one = [peer(1)];
        s.submit(range(1), false);
        let sent = s.assign(now, &one);
        assert!(s.reply(sent[0].0, now, answer(1), 100, &one));
        assert!(s.pop_done().is_some());
        s.submit(range(2), false);
        let mut waited = Duration::ZERO;
        loop {
            let sent = s.assign(now, &one);
            assert_eq!(sent.len(), 1);
            assert!(s.reply(sent[0].0, now, empty(2), 100, &one));
            if let Some(done) = s.pop_done() {
                assert_eq!(done.0, 2);
                break;
            }
            let t = s.next_wake(now).expect("a refusal waits");
            assert!(t - now <= REFUSAL_MAX_WAIT);
            waited += t - now;
            now = t;
        }
        assert_eq!(s.stats.refused, u64::from(MAX_REFUSALS));
        assert!(waited <= REFUSAL_MAX_WAIT * MAX_REFUSALS);
        // and today's rule takes over: the root is gone from that peer
        assert_eq!(s.usable(&one, Some(ROOT)), 0);
    }

    #[test]
    fn when_no_peer_is_left_with_the_data_the_empty_answer_stands() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1)];
        s.submit(range(1), false);
        let sent = s.assign(now, &peers);
        assert!(s.reply(sent[0].0, now, empty(1), 100, &peers));
        assert_eq!(s.pop_done().map(|(i, r)| (i, r.is_ok())), Some((1, true)));
        // a later request for that root has no peer: finished as unavailable, at once
        s.submit(range(2), false);
        assert!(s.assign(now, &peers).is_empty());
        assert_eq!(s.pop_done(), Some((2, Err(PeerError::Unavailable))));
    }

    #[test]
    fn trie_nodes_go_to_snap_1_peers_and_access_lists_to_snap_2_peers() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let mut two = peer(2);
        two.snap1 = false;
        two.snap2 = true;
        let peers = [two, peer(1)];
        let nodes = Snap::GetTrieNodes(GetTrieNodes {
            id: 1,
            root: ROOT,
            paths: vec![],
            bytes: 100,
        });
        s.submit(nodes, false);
        s.submit(range(2), false);
        let sent = s.assign(now, &peers);
        let (p, _) = sent.iter().find(|(_, r)| r.id() == 1).unwrap();
        assert_eq!(*p, id(1));
        // only a snap/2 peer: no node can be asked
        let mut s = Sched::default();
        s.submit(
            Snap::GetTrieNodes(GetTrieNodes {
                id: 5,
                root: ROOT,
                paths: vec![],
                bytes: 1,
            }),
            false,
        );
        assert!(s.assign(now, &[two]).is_empty());
        assert_eq!(s.pop_done(), Some((5, Err(PeerError::Unavailable))));
        let _ = TrieNodes {
            id: 0,
            nodes: vec![],
        };
        // an xOne request only to an xpre peer
        let mut s = Sched::default();
        s.submit(range(6), true);
        assert!(s.assign(now, &[peer(1)]).is_empty());
        let mut x = peer(3);
        x.xpre = true;
        s.submit(range(7), true);
        assert_eq!(s.assign(now, &[peer(1), x]).len(), 1);
    }

    #[test]
    fn a_request_is_sized_and_timed_by_what_its_peer_showed() {
        let (mut s, now) = (Sched::default(), Instant::now());
        let peers = [peer(1)];
        // slow answers: 20 KB/s for 2 s each
        for n in 1..=20u64 {
            s.submit(
                Snap::GetByteCodes(GetByteCodes {
                    id: n,
                    hashes: vec![],
                    bytes: 512 * 1024,
                }),
                false,
            );
            let sent = s.assign(now, &peers);
            assert_eq!(sent.len(), 1);
            assert!(s.reply(
                id(1),
                now + Duration::from_secs(2),
                answer(n),
                40 * 1024,
                &peers
            ));
            s.pop_done();
        }
        s.submit(
            Snap::GetByteCodes(GetByteCodes {
                id: 99,
                hashes: vec![],
                bytes: 512 * 1024,
            }),
            false,
        );
        let sent = s.assign(now, &peers);
        assert_eq!(sent[0].1.bytes(), Some(xone_snap::rate::MIN_REQUEST));
        // its deadline follows its answer time: shorter than the default 15 s
        assert!(s.next_deadline().unwrap() < now + xone_snap::rate::MAX_TIMEOUT);
    }

    #[test]
    fn a_peer_that_answers_codes_but_empty_storage_at_a_served_root_gives_up_after_bounded_waits() {
        let (mut s, mut now) = (Sched::default(), Instant::now());
        let one = [peer(1)];
        s.submit(storage(1), false);
        let sent = s.assign(now, &one);
        assert!(s.reply(sent[0].0, now, answer(1), 100, &one));
        assert!(s.pop_done().is_some());
        s.submit(storage(2), false);
        let mut code = 100;
        let mut rounds = 0;
        loop {
            rounds += 1;
            assert!(
                rounds <= 2 * MAX_REFUSALS,
                "the empty storage answers never ended the request"
            );
            let sent = s.assign(now, &one);
            assert_eq!(sent.len(), 1);
            assert!(s.reply(sent[0].0, now, empty(2), 100, &one));
            if let Some(done) = s.pop_done() {
                assert_eq!(done.0, 2);
                break;
            }
            now = s.next_wake(now).expect("a refusal waits");
            // the peer serves a bytecode request meanwhile: codes name no root
            code += 1;
            s.submit(
                Snap::GetByteCodes(GetByteCodes {
                    id: code,
                    hashes: vec![],
                    bytes: 512 * 1024,
                }),
                false,
            );
            // the code request goes first, as it does when another peer held the storage one
            s.queue.rotate_left(1);
            let sent = s.assign(now, &one);
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].1.id(), code);
            assert!(s.reply(sent[0].0, now, answer(code), 100, &one));
            assert_eq!(
                s.pop_done().map(|(i, r)| (i, r.is_ok())),
                Some((code, true))
            );
        }
        assert_eq!(s.stats.refused, u64::from(MAX_REFUSALS));
        assert_eq!(s.usable(&one, Some(ROOT)), 0);
    }
}
