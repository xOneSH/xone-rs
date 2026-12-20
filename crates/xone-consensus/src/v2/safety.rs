//! XDPoS V2 signer safety (ADR-010): the pure decision and the record bytes.
//! No I/O, no clock, no keys. Rule sources are cited as geth-XDC file:line in the ADR.

use alloy_primitives::keccak256;
use alloy_primitives::{Address, B256};
use std::time::{Duration, Instant};
use xone_primitives::{Cause, Durability};

/// What a signature is for. The digest of a timeout is its sig hash (round and gap).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Vote = 1,
    Timeout = 2,
    Propose = 3,
    /// A V1 block seal (M1) or co-signature (M2), keyed by block number: its own slot, because V2
    /// rounds and V1 heights are different counters and a height never bounds a round.
    SealV1 = 4,
}

impl Kind {
    fn idx(self) -> usize {
        #[allow(clippy::as_conversions)] // fieldless enum discriminant (1..=3)
        let d = self as usize;
        d - 1
    }
}

/// Facts about a proposal that only the consensus step can compute from the chain.
/// Used by the voting rule only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VoteCtx {
    /// Round of the QC the proposal carries.
    pub qc_round: u64,
    /// The proposal extends the block of the lock QC.
    pub extends_lock: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Intent {
    pub kind: Kind,
    pub round: u64,
    pub digest: B256,
    pub ctx: VoteCtx,
}

impl Intent {
    pub fn new(kind: Kind, round: u64, digest: B256) -> Self {
        Self {
            kind,
            round,
            digest,
            ctx: VoteCtx::default(),
        }
    }

    pub fn vote(round: u64, digest: B256, qc_round: u64, extends_lock: bool) -> Self {
        Self {
            ctx: VoteCtx {
                qc_round,
                extends_lock,
            },
            ..Self::new(Kind::Vote, round, digest)
        }
    }

    /// `kind u8 | round u64 LE | digest 32`. The context is not stored: a retry is matched on these 41 bytes.
    pub fn to_bytes(&self) -> [u8; 41] {
        let mut b = [0; 41];
        #[allow(clippy::as_conversions)] // fieldless enum discriminant (1..=3)
        let kind = self.kind as u8;
        b[0] = kind;
        b[1..9].copy_from_slice(&self.round.to_le_bytes());
        b[9..].copy_from_slice(self.digest.as_slice());
        b
    }
}

/// The highest signature of one kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Slot {
    pub round: u64,
    pub digest: B256,
}

/// Block reference of a QC. Same fields as the V2 `BlockInfo`; swap when that lands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockRef {
    pub hash: B256,
    pub round: u64,
    pub number: u64,
}

/// Non-reversible signing state. Every field only grows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyRecord {
    pub identity: Address,
    /// Writes of this record. Not a clock.
    pub seq: u64,
    /// Highest round of a vote. A later vote needs a round above it. A timeout does not raise this (geth G11).
    pub highest_voted_round: u64,
    /// Highest signed round and digest, indexed by `Kind` (vote, timeout, propose, V1 seal).
    pub signed: [Slot; 4],
    pub lock_qc: Option<BlockRef>,
    pub highest_qc: BlockRef,
    pub highest_tc: u64,
}

pub const RECORD_LEN: usize = 339;
const MAGIC: &[u8; 4] = b"XSR1";
const VERSION: u16 = 2;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("record length {0}, expected {RECORD_LEN}")]
    Length(usize),
    #[error("bad magic")]
    Magic,
    #[error("format version {0}")]
    Version(u16),
    #[error("checksum mismatch")]
    Checksum,
    #[error("non-canonical lock flag or padding")]
    Layout,
    /// A field read ran past the end of the record.
    #[error("record ends inside a field")]
    Short,
}

impl SafetyRecord {
    pub fn new(identity: Address) -> Self {
        Self {
            identity,
            seq: 0,
            highest_voted_round: 0,
            signed: [Slot::default(); 4],
            lock_qc: None,
            highest_qc: BlockRef::default(),
            highest_tc: 0,
        }
    }

    /// All integers little endian. Layout (339 bytes):
    /// magic 4 | version 2 | identity 20 | seq 8 | highest_voted_round 8 |
    /// 4 x (round 8 | digest 32) | lock flag 1 | lock QC 48 | highest QC 48 |
    /// highest_tc 8 | keccak256 of the preceding 307 bytes.
    /// A QC is `hash 32 | round 8 | number 8`.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(RECORD_LEN);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&VERSION.to_le_bytes());
        b.extend_from_slice(self.identity.as_slice());
        b.extend_from_slice(&self.seq.to_le_bytes());
        b.extend_from_slice(&self.highest_voted_round.to_le_bytes());
        for s in &self.signed {
            b.extend_from_slice(&s.round.to_le_bytes());
            b.extend_from_slice(s.digest.as_slice());
        }
        b.push(u8::from(self.lock_qc.is_some()));
        // absent lock encodes as an all-zero ref after the flag byte; the flag disambiguates
        #[allow(clippy::disallowed_methods)]
        let lock = self.lock_qc.unwrap_or_default();
        put_ref(&mut b, &lock);
        put_ref(&mut b, &self.highest_qc);
        b.extend_from_slice(&self.highest_tc.to_le_bytes());
        let sum = keccak256(&b);
        b.extend_from_slice(sum.as_slice());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        if b.len() != RECORD_LEN {
            return Err(DecodeError::Length(b.len()));
        }
        let (body, sum) = b.split_at(RECORD_LEN - 32);
        if &body[..4] != MAGIC {
            return Err(DecodeError::Magic);
        }
        let version = u16::from_le_bytes([body[4], body[5]]);
        if version != VERSION {
            return Err(DecodeError::Version(version));
        }
        if keccak256(body).as_slice() != sum {
            return Err(DecodeError::Checksum);
        }
        let mut r = Reader(&body[6..]);
        let identity = Address::from_slice(r.take(20)?);
        let seq = r.u64()?;
        let highest_voted_round = r.u64()?;
        let mut signed = [Slot::default(); 4];
        for s in &mut signed {
            *s = Slot {
                round: r.u64()?,
                digest: r.b256()?,
            };
        }
        let flag = r.take(1)?[0];
        let lock = r.block_ref()?;
        let lock_qc = match (flag, lock == BlockRef::default()) {
            (1, _) => Some(lock),
            (0, true) => None,
            _ => return Err(DecodeError::Layout),
        };
        let highest_qc = r.block_ref()?;
        let highest_tc = r.u64()?;
        Ok(Self {
            identity,
            seq,
            // Repairs a record written by an older import: a vote is a voted round.
            highest_voted_round: highest_voted_round.max(signed[Kind::Vote.idx()].round),
            signed,
            lock_qc,
            highest_qc,
            highest_tc,
        })
    }

    /// A QC was seen. Mirrors geth `processQC`: highest QC by round (utils.go:480-486), lock
    /// replaced by the QC carried in the certified block when its round is higher (utils.go:505-506).
    /// Returns true if the record changed.
    pub fn observe_qc(&mut self, qc: BlockRef, lock_candidate: Option<BlockRef>) -> bool {
        let mut changed = false;
        if qc.round > self.highest_qc.round {
            self.highest_qc = qc;
            changed = true;
        }
        if let Some(c) = lock_candidate {
            if self.lock_qc.is_none_or(|l| c.round > l.round) {
                self.lock_qc = Some(c);
                changed = true;
            }
        }
        self.seq = self.seq.saturating_add(u64::from(changed));
        changed
    }

    /// A TC was seen. Mirrors geth `processTC` (timeout.go:476-478).
    pub fn observe_tc(&mut self, round: u64) -> bool {
        let changed = round > self.highest_tc;
        if changed {
            self.highest_tc = round;
            self.seq = self.seq.saturating_add(1);
        }
        changed
    }

    /// A signature of our key was seen on the network. Raises the record if it is above it.
    /// Returns true if the sighting is not explained by the record (stale record or a second signer).
    pub fn sight(&mut self, kind: Kind, round: u64, digest: B256) -> bool {
        let slot = self.signed[kind.idx()];
        if round < slot.round || (round == slot.round && digest == slot.digest) {
            return false;
        }
        if round > slot.round || (kind == Kind::Timeout && digest != slot.digest) {
            self.signed[kind.idx()] = Slot { round, digest };
            // geth G11: a timeout does not raise highestVotedRound.
            if kind == Kind::Vote {
                self.highest_voted_round = self.highest_voted_round.max(round);
            }
            self.seq = self.seq.saturating_add(1);
        }
        true
    }

    /// No field of `self` is below the same field of `old`.
    pub fn dominates(&self, old: &Self) -> bool {
        self.identity == old.identity
            && self.seq >= old.seq
            && self.highest_voted_round >= old.highest_voted_round
            && self
                .signed
                .iter()
                .zip(&old.signed)
                .all(|(a, b)| a.round >= b.round)
            && self.lock_qc.map(|l| l.round) >= old.lock_qc.map(|l| l.round)
            && self.highest_qc.round >= old.highest_qc.round
            && self.highest_tc >= old.highest_tc
    }
}

impl SafetyRecord {
    /// The fieldwise maximum of two records of one identity: the record that holds everything either
    /// holds. The machine's record (its observations) and the unit's (every signature, proposals
    /// included) are joined before a write, so neither lowers the other. `seq` counts the writes.
    pub fn join(&self, o: &Self) -> Self {
        let by_round = |a: Option<BlockRef>, b: Option<BlockRef>| match (a, b) {
            (Some(x), Some(y)) => Some(if y.round > x.round { y } else { x }),
            (x, None) => x,
            (None, y) => y,
        };
        let mut j = self.clone();
        j.highest_voted_round = j.highest_voted_round.max(o.highest_voted_round);
        for (a, b) in j.signed.iter_mut().zip(&o.signed) {
            if b.round > a.round {
                *a = *b;
            }
        }
        j.lock_qc = by_round(j.lock_qc, o.lock_qc);
        if o.highest_qc.round > j.highest_qc.round {
            j.highest_qc = o.highest_qc;
        }
        j.highest_tc = j.highest_tc.max(o.highest_tc);
        // Never below either seq, so the join dominates both; one more when it holds something new.
        j.seq = self.seq.max(o.seq).saturating_add(u64::from(j != *self));
        j
    }
}

fn put_ref(b: &mut Vec<u8>, r: &BlockRef) {
    b.extend_from_slice(r.hash.as_slice());
    b.extend_from_slice(&r.round.to_le_bytes());
    b.extend_from_slice(&r.number.to_le_bytes());
}

/// A cursor over the record body. A read past the end is a typed error, never a zero or a panic, so the
/// decoder does not depend on the caller's length check.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], DecodeError> {
        let (h, t) = self.0.split_at_checked(n).ok_or(DecodeError::Short)?;
        self.0 = t;
        Ok(h)
    }
    fn u64(&mut self) -> Result<u64, DecodeError> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| DecodeError::Short)?;
        Ok(u64::from_le_bytes(b))
    }
    fn b256(&mut self) -> Result<B256, DecodeError> {
        Ok(B256::from_slice(self.take(32)?))
    }
    fn block_ref(&mut self) -> Result<BlockRef, DecodeError> {
        Ok(BlockRef {
            hash: self.b256()?,
            round: self.u64()?,
            number: self.u64()?,
        })
    }
}

/// Why no signature may be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("storage cannot guarantee durability: {0:?}")]
    Degraded(Cause),
    #[error("round 0 is never signed")]
    RoundZero,
    /// One signature per kind and round: this round already has another digest.
    #[error("{kind:?} round {round} already signed with another digest")]
    Conflict { kind: Kind, round: u64 },
    #[error("{kind:?} round {round} is not above the signed round {bound}")]
    BelowBound { kind: Kind, round: u64, bound: u64 },
    /// A timeout for this round or a later one was signed.
    #[error("vote for round {round} after a vote or timeout at round {bound}")]
    TimedOut { round: u64, bound: u64 },
    #[error("proposal does not extend the lock (QC round {qc_round} <= lock round {lock_round})")]
    Lock { qc_round: u64, lock_round: u64 },
}

/// May this intent be signed? On success returns the record to persist before signing.
/// A returned record equal to the input means the intent is already in the record:
/// a retry. It must give the same signature (deterministic signer) and needs no write.
pub fn decide(
    rec: &SafetyRecord,
    i: &Intent,
    durability: Durability,
) -> Result<SafetyRecord, Refusal> {
    if let Durability::Degraded(c) = durability {
        return Err(Refusal::Degraded(c));
    }
    // Round 0 is the initial value of every guard (geth engine.go:235, vote.go:406).
    if i.round == 0 {
        return Err(Refusal::RoundZero);
    }
    let slot = rec.signed[i.kind.idx()];
    // No timeout below a voted round. The vote slot counts too: a record from an old import or
    // decode can hold a vote above `highest_voted_round`.
    let vote_bound = rec
        .highest_voted_round
        .max(rec.signed[Kind::Vote.idx()].round);
    if slot.round == i.round {
        // A retry. A vote that was authorised but never sent is not released after a timeout
        // for the same or a later round was signed (ADR-010 section 7).
        let t = rec.signed[Kind::Timeout.idx()].round;
        if i.kind == Kind::Vote && slot.digest == i.digest && t >= i.round {
            return Err(Refusal::TimedOut {
                round: i.round,
                bound: t,
            });
        }
        return if slot.digest == i.digest {
            Ok(rec.clone())
        } else if i.kind == Kind::Timeout && i.round < vote_bound {
            // A new digest is a new timeout: it may not go below a voted round either.
            Err(Refusal::BelowBound {
                kind: i.kind,
                round: i.round,
                bound: vote_bound,
            })
        } else if i.kind == Kind::Timeout {
            // geth `sendTimeout` recomputes the gap from the current head and signs again
            // (`timeout.go:225-258`, `OnCountdownTimeout`). A late epoch block in the same
            // round changes `gapNumber` and therefore the digest. Votes, proposals
            // and V1 seals still refuse a second digest.
            let mut next = rec.clone();
            next.seq = next.seq.saturating_add(1);
            next.signed[i.kind.idx()] = Slot {
                round: i.round,
                digest: i.digest,
            };
            Ok(next)
        } else {
            Err(Refusal::Conflict {
                kind: i.kind,
                round: i.round,
            })
        };
    }
    if i.round < slot.round {
        return Err(Refusal::BelowBound {
            kind: i.kind,
            round: i.round,
            bound: slot.round,
        });
    }
    match i.kind {
        Kind::Vote => {
            // vote.go:406-411: no vote for a round <= highest voted. The bound also holds timeouts.
            if i.round <= rec.highest_voted_round {
                return Err(Refusal::TimedOut {
                    round: i.round,
                    bound: rec.highest_voted_round,
                });
            }
            // geth signs a timeout only for `currentRound` (timeout.go:101) and votes only for
            // `currentRound` (vote.go:414), which never goes down: no vote below a signed timeout.
            // The same round stays allowed (G11). A restart can put the round below it.
            let t = rec.signed[Kind::Timeout.idx()].round;
            if i.round < t {
                return Err(Refusal::TimedOut {
                    round: i.round,
                    bound: t,
                });
            }
            // vote.go:422-443: vote if the QC is above the lock or the proposal extends the lock.
            if let Some(l) = rec.lock_qc {
                if !(i.ctx.qc_round > l.round || i.ctx.extends_lock) {
                    return Err(Refusal::Lock {
                        qc_round: i.ctx.qc_round,
                        lock_round: l.round,
                    });
                }
            }
        }
        // A timeout may not go below a voted round (the timeout slot also refuses a lower timeout).
        Kind::Timeout if i.round < vote_bound => {
            return Err(Refusal::BelowBound {
                kind: i.kind,
                round: i.round,
                bound: vote_bound,
            });
        }
        // mining.go:26: one proposal per round, none below the highest.
        _ => {}
    }
    let mut next = rec.clone();
    next.seq = next.seq.saturating_add(1);
    next.signed[i.kind.idx()] = Slot {
        round: i.round,
        digest: i.digest,
    };
    // geth G11 (`timeout.go`, `vote.go:406`): a timeout does not change highestVotedRound, so a
    // late proposal for the same round can still be voted until a TC moves the round.
    if i.kind == Kind::Vote {
        next.highest_voted_round = i.round;
    }
    Ok(next)
}

/// Peers the node needs for a second of the ADR-010 quiet window to count.
/// Below this a node may be partitioned and hear only a few liars, so its silence proves nothing.
pub const FENCE_MIN_PEERS: usize = 3;
/// A gossip message counts for this long after it arrived (ADR-010 section 8).
pub const FENCE_GOSSIP_FRESH: Duration = Duration::from_secs(5);

/// Cross-host fence (ADR-010 section 8). `quiet` is the window in wall seconds of
/// connected time with valid gossip. The signer is closed from start until `quiet`
/// seconds pass with no unexplained sighting of its key.
#[derive(Clone, Copy, Debug)]
pub struct Fence {
    quiet: u32,
    left: u32,
    /// Point of the clock up to which time is accounted (credited or skipped). `None`
    /// until the first [`Self::credit`] (and again after [`Self::sighted`]), so
    /// pre-sighting time never counts.
    last: Option<Instant>,
    /// The latest valid gossip time seen with enough peers. `None` after a call
    /// without peers or gossip, so a silence is never bridged across it.
    gossip: Option<Instant>,
    /// Credited time below one second, kept for the next call.
    owed: Duration,
}

impl Fence {
    pub fn start(quiet: u32) -> Self {
        Self {
            quiet,
            left: quiet,
            last: None,
            gossip: None,
            owed: Duration::ZERO,
        }
    }

    /// Planned key handover (ADR-010 section 8): the first wait is `first` seconds, below the
    /// window. Only the first wait is lowered: [`Self::sighted`] still restarts the full window.
    pub fn set_handover(&mut self, first: u32) {
        self.left = self.left.min(first);
    }

    /// One second of the window (tests and devnets). Production uses [`Self::credit`].
    pub fn tick(&mut self) {
        self.tick_by(1);
    }

    /// Credit `secs` of wall time.
    pub fn tick_by(&mut self, secs: u32) {
        self.left = self.left.saturating_sub(secs);
    }

    /// [`Self::credit_bridged`] with a bridge of [`FENCE_GOSSIP_FRESH`].
    pub fn credit(&mut self, now: Instant, peers: usize, heard: Option<Instant>) -> u32 {
        self.credit_bridged(now, peers, heard, FENCE_GOSSIP_FRESH)
    }

    /// Credit the wall time since the last call. `now` is injected so tests are exact.
    ///
    /// Time counts only with at least [`FENCE_MIN_PEERS`] `peers` and valid gossip:
    /// - up to `heard + FENCE_GOSSIP_FRESH` after a gossip message;
    /// - across a silence between two valid gossip messages at most `bridge` apart.
    ///   The silence is credited only when the second message arrives, so a
    ///   node that is partitioned after its last message never gets the silent tail.
    ///
    /// A silence longer than `bridge`, or time with too few peers or no gossip, is
    /// skipped. A late call loses no counted second. The first call, and the first
    /// after [`Self::sighted`], only arms the clock. Returns the seconds credited.
    pub fn credit_bridged(
        &mut self,
        now: Instant,
        peers: usize,
        heard: Option<Instant>,
        bridge: Duration,
    ) -> u32 {
        let heard = heard.filter(|_| peers >= FENCE_MIN_PEERS);
        let Some(last) = self.last else {
            self.last = Some(now);
            self.gossip = heard;
            return 0;
        };
        let Some(h) = heard else {
            self.last = Some(now);
            self.gossip = None;
            return 0;
        };
        let mut got = Duration::ZERO;
        let mut from = last;
        let bridged = self
            .gossip
            .is_some_and(|g| h.saturating_duration_since(g) <= bridge);
        if !bridged && h > from {
            // the fresh tail of the previous message counts, the silence after it does not
            if let Some(g) = self.gossip {
                got += (g + FENCE_GOSSIP_FRESH)
                    .min(h)
                    .saturating_duration_since(from);
            }
            from = h;
        }
        let upto = (h + FENCE_GOSSIP_FRESH).min(now);
        got += upto.saturating_duration_since(from);
        self.last = Some(from.max(upto));
        if self.gossip.is_none_or(|g| h > g) {
            self.gossip = Some(h);
        }
        self.owed += got;
        let whole = self.owed.as_secs();
        self.owed -= Duration::from_secs(whole);
        let secs = u32::try_from(whole).unwrap_or(u32::MAX);
        self.tick_by(secs);
        secs
    }

    /// `SafetyRecord::sight` returned true: restart the window. Elapsed time
    /// before the sighting is not applied to the new window.
    pub fn sighted(&mut self) {
        self.left = self.quiet;
        self.last = None;
        self.gossip = None;
        self.owed = Duration::ZERO;
    }

    pub fn open(&self) -> bool {
        self.left == 0
    }

    /// Ticks left before the fence opens.
    pub fn left(&self) -> u32 {
        self.left
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(n: u8) -> B256 {
        B256::with_last_byte(n)
    }

    fn rec() -> SafetyRecord {
        SafetyRecord::new(Address::repeat_byte(7))
    }

    #[test]
    fn intent_bytes_are_kind_round_digest() {
        let b = Intent::vote(0x0102, d(9), 5, true).to_bytes();
        assert_eq!(b[0], 1);
        assert_eq!(b[1..9], 0x0102u64.to_le_bytes());
        assert_eq!(b[9..], *d(9).as_slice());
        assert_eq!(Intent::new(Kind::SealV1, 0, B256::ZERO).to_bytes()[0], 4);
    }

    #[test]
    fn highest_qc_rises_only_on_a_higher_round() {
        let q = |round, n| BlockRef {
            hash: d(n),
            round,
            number: 100 + u64::from(n),
        };
        let mut r = rec();
        assert!(r.observe_qc(q(5, 1), None));
        assert_eq!(r.highest_qc, q(5, 1));
        let seq = r.seq;
        assert!(!r.observe_qc(q(5, 2), None), "equal round");
        assert!(!r.observe_qc(q(4, 3), None), "lower round");
        assert_eq!((r.highest_qc, r.seq), (q(5, 1), seq));
        assert!(r.observe_qc(q(6, 4), None));
        assert_eq!(r.highest_qc, q(6, 4));
    }

    #[test]
    fn observations_count_one_step_each_and_a_tc_needs_a_higher_round() {
        let q = BlockRef {
            hash: d(1),
            round: 5,
            number: 101,
        };
        let mut r = rec();
        let s0 = r.seq;
        assert!(r.observe_qc(q, None));
        assert_eq!(r.seq, s0 + 1);
        assert!(!r.observe_qc(q, None));
        assert_eq!(r.seq, s0 + 1, "no change, no step");
        assert!(r.observe_tc(8));
        assert_eq!((r.highest_tc, r.seq), (8, s0 + 2));
        assert!(r.observe_tc(9));
        assert_eq!(r.seq, s0 + 3);
        assert!(!r.observe_tc(9), "equal round");
        assert!(!r.observe_tc(3), "lower round");
        assert_eq!((r.highest_tc, r.seq), (9, s0 + 3));
    }

    #[test]
    fn sight_steps_seq_and_a_same_round_timeout_digest_replaces_the_slot() {
        let mut r = rec();
        let s0 = r.seq;
        assert!(r.sight(Kind::Timeout, 4, d(1)));
        assert_eq!(r.seq, s0 + 1);
        assert!(r.sight(Kind::Timeout, 4, d(2)), "same round, new digest");
        assert_eq!(
            (r.signed[Kind::Timeout.idx()].digest, r.seq),
            (d(2), s0 + 2)
        );
        assert!(r.sight(Kind::Vote, 4, d(3)));
        assert!(
            r.sight(Kind::Vote, 4, d(4)),
            "a vote digest at the same round is not stored"
        );
        assert_eq!((r.signed[Kind::Vote.idx()].digest, r.seq), (d(3), s0 + 3));
    }

    #[test]
    fn dominates_checks_every_field() {
        let q = |round| BlockRef {
            hash: d(1),
            round,
            number: 1,
        };
        let base = rec();
        assert!(base.dominates(&base));
        let mut hi = base.clone();
        hi.seq += 1;
        assert!(hi.dominates(&base) && !base.dominates(&hi), "seq");
        let mut x = base.clone();
        x.highest_voted_round = 1;
        assert!(!base.dominates(&x), "voted round");
        let mut x = base.clone();
        x.signed[Kind::Timeout.idx()].round = 1;
        assert!(!base.dominates(&x), "slot");
        let mut x = base.clone();
        x.lock_qc = Some(q(1));
        assert!(!base.dominates(&x), "lock");
        let mut x = base.clone();
        x.highest_qc = q(1);
        assert!(!base.dominates(&x), "qc");
        let mut x = base.clone();
        x.highest_tc = 1;
        assert!(!base.dominates(&x), "tc");
        let mut x = base.clone();
        x.identity = Address::repeat_byte(8);
        assert!(!x.dominates(&base), "identity");
    }

    #[test]
    fn join_keeps_the_higher_round_lock_and_ties_keep_self() {
        let lock = |round, n| {
            let mut r = rec();
            r.lock_qc = Some(BlockRef {
                hash: d(n),
                round,
                number: 1,
            });
            r
        };
        let (a, hi, lo, tie) = (lock(5, 1), lock(7, 2), lock(3, 3), lock(5, 4));
        assert_eq!(a.join(&hi).lock_qc, hi.lock_qc);
        assert_eq!(a.join(&lo).lock_qc, a.lock_qc);
        assert_eq!(a.join(&tie).lock_qc, a.lock_qc);
        assert_eq!(rec().join(&a).lock_qc, a.lock_qc, "none joins to the other");
        assert_eq!(a.join(&rec()).lock_qc, a.lock_qc);
    }

    #[test]
    fn join_slots_and_qc_take_only_a_higher_round_and_seq_steps_once() {
        let q = |round, n| BlockRef {
            hash: d(n),
            round,
            number: 1,
        };
        let slot = |round, n| Slot {
            round,
            digest: d(n),
        };
        let mut a = rec();
        a.signed[0] = slot(5, 1);
        a.highest_qc = q(5, 1);
        a.seq = 3;
        for (round, want_new) in [(5, false), (4, false), (6, true)] {
            let mut o = rec();
            o.signed[0] = slot(round, 2);
            o.highest_qc = q(round, 2);
            o.seq = 7;
            let j = a.join(&o);
            let n = if want_new { 2 } else { 1 };
            assert_eq!(
                (j.signed[0], j.highest_qc.hash),
                (slot(j.signed[0].round, n), d(n)),
                "round {round}"
            );
            assert_eq!(j.seq, if want_new { 8 } else { 7 }, "round {round}");
        }
        let mut o = rec();
        o.seq = 1;
        let j = a.join(&o);
        assert_eq!(j, a, "nothing new");
        o.highest_tc = 2;
        assert_eq!(a.join(&o).seq, 4, "self seq plus one when self is higher");
    }

    fn ok(r: &SafetyRecord, i: Intent) -> SafetyRecord {
        decide(r, &i, Durability::Durable).unwrap()
    }

    fn err(r: &SafetyRecord, i: Intent) -> Refusal {
        decide(r, &i, Durability::Durable).unwrap_err()
    }

    #[test]
    fn encoding_round_trip_and_rejects() {
        let mut r = rec();
        r = ok(&r, Intent::vote(5, d(1), 4, false));
        r = ok(&r, Intent::new(Kind::Timeout, 6, d(2)));
        r = ok(&r, Intent::new(Kind::Propose, 9, d(3)));
        r.observe_qc(
            BlockRef {
                hash: d(4),
                round: 8,
                number: 80,
            },
            Some(BlockRef {
                hash: d(5),
                round: 7,
                number: 79,
            }),
        );
        r.observe_tc(8);
        let b = r.encode();
        assert_eq!(b.len(), RECORD_LEN);
        assert_eq!(SafetyRecord::decode(&b), Ok(r.clone()));
        let empty = rec();
        assert_eq!(SafetyRecord::decode(&empty.encode()), Ok(empty));
        assert_eq!(SafetyRecord::decode(&b[1..]), Err(DecodeError::Length(338)));
        for i in 0..b.len() {
            let mut c = b.clone();
            c[i] ^= 1;
            assert!(SafetyRecord::decode(&c).is_err(), "byte {i}");
        }
        // Fixed bytes of a known record: the layout is part of the format.
        let mut known = rec();
        known.seq = 1;
        known.highest_voted_round = 2;
        let e = known.encode();
        assert_eq!(&e[..6], b"XSR1\x02\x00");
        assert_eq!(&e[6..26], &[7; 20]);
        assert_eq!(&e[26..34], &1u64.to_le_bytes());
        assert_eq!(&e[34..42], &2u64.to_le_bytes());
    }

    #[test]
    fn one_vote_per_round_and_replay() {
        let r = ok(&rec(), Intent::vote(5, d(1), 4, false));
        assert_eq!(r.highest_voted_round, 5);
        assert_eq!(
            ok(&r, Intent::vote(5, d(1), 4, false)),
            r,
            "replay writes nothing"
        );
        assert_eq!(
            err(&r, Intent::vote(5, d(2), 4, false)),
            Refusal::Conflict {
                kind: Kind::Vote,
                round: 5
            }
        );
        assert_eq!(
            err(&r, Intent::vote(4, d(2), 3, false)),
            Refusal::BelowBound {
                kind: Kind::Vote,
                round: 4,
                bound: 5
            }
        );
        assert_eq!(
            err(&rec(), Intent::vote(0, d(1), 0, true)),
            Refusal::RoundZero
        );
    }

    #[test]
    fn lock_rule() {
        let mut r = rec();
        r.observe_qc(
            BlockRef::default(),
            Some(BlockRef {
                hash: d(9),
                round: 10,
                number: 1,
            }),
        );
        assert_eq!(
            err(&r, Intent::vote(12, d(1), 10, false)),
            Refusal::Lock {
                qc_round: 10,
                lock_round: 10
            }
        );
        ok(&r, Intent::vote(12, d(1), 10, true));
        ok(&r, Intent::vote(12, d(1), 11, false));
        // geth utils.go:505: the lock only rises.
        r.observe_qc(
            BlockRef::default(),
            Some(BlockRef {
                hash: d(8),
                round: 3,
                number: 1,
            }),
        );
        assert_eq!(r.lock_qc.unwrap().round, 10);
    }

    #[test]
    fn timeout_rule() {
        let r = ok(&rec(), Intent::vote(5, d(1), 4, false));
        // vote then timeout in the same round is allowed; the timeout retry is a replay,
        // the vote retry is not (it would be emitted after the timeout).
        let t = ok(&r, Intent::new(Kind::Timeout, 5, d(2)));
        assert_eq!(ok(&t, Intent::new(Kind::Timeout, 5, d(2))), t);
        assert_eq!(
            err(&t, Intent::vote(5, d(1), 4, false)),
            Refusal::TimedOut { round: 5, bound: 5 }
        );
        // a second timeout digest of the same round (a new gap) is signed.
        let t2 = ok(&t, Intent::new(Kind::Timeout, 5, d(3)));
        assert_eq!(t2.signed[Kind::Timeout.idx()].digest, d(3));
        assert_eq!(ok(&t2, Intent::new(Kind::Timeout, 5, d(3))), t2);
        // geth G11: timeout first, then a vote for that round is allowed.
        let t = ok(&rec(), Intent::new(Kind::Timeout, 7, d(2)));
        assert_eq!(
            t.highest_voted_round, 0,
            "a timeout does not raise the vote bound"
        );
        let v = ok(&t, Intent::vote(7, d(1), 6, true));
        assert_eq!(v.highest_voted_round, 7);
        assert_eq!(
            err(&v, Intent::vote(7, d(3), 6, true)),
            Refusal::Conflict {
                kind: Kind::Vote,
                round: 7
            }
        );
        ok(&t, Intent::vote(8, d(1), 7, true));
        // a vote already recorded still bounds later votes, even after a later timeout
        let voted = ok(&rec(), Intent::vote(5, d(1), 4, false));
        let t = ok(&voted, Intent::new(Kind::Timeout, 7, d(2)));
        assert_eq!(t.highest_voted_round, 5);
        assert_eq!(
            err(&t, Intent::vote(5, d(1), 4, false)),
            Refusal::TimedOut { round: 5, bound: 7 }
        );
        ok(&t, Intent::vote(7, d(1), 6, true));
        // no timeout below a voted round.
        let v = ok(&rec(), Intent::vote(9, d(1), 8, true));
        assert_eq!(
            err(&v, Intent::new(Kind::Timeout, 8, d(2))),
            Refusal::BelowBound {
                kind: Kind::Timeout,
                round: 8,
                bound: 9
            }
        );
    }

    /// timeout at round 846000, then a late proposal for that round is voted (geth G11).
    /// The double-vote safety rule still refuses a second digest for the same round.
    #[test]
    fn late_proposal_is_voted_after_timeout_of_the_same_round() {
        let t = ok(&rec(), Intent::new(Kind::Timeout, 846_000, d(2)));
        assert_eq!(t.highest_voted_round, 0);
        let v = ok(&t, Intent::vote(846_000, d(1), 845_999, true));
        assert_eq!(v.highest_voted_round, 846_000);
        assert_eq!(
            err(&v, Intent::vote(846_000, d(3), 845_999, true)),
            Refusal::Conflict {
                kind: Kind::Vote,
                round: 846_000
            }
        );
    }

    /// A timeout at round 2 refuses a later vote for round 1 (geth never votes below `currentRound`).
    #[test]
    fn no_vote_below_a_signed_timeout() {
        let t = ok(&rec(), Intent::new(Kind::Timeout, 2, d(2)));
        assert_eq!(
            err(&t, Intent::vote(1, d(1), 0, true)),
            Refusal::TimedOut { round: 1, bound: 2 }
        );
        ok(&t, Intent::vote(2, d(1), 1, true));
    }

    /// after a timeout at head 852528, a late epoch block changes the gap and
    /// the same round is timed out again with the new sig hash (geth sendTimeout).
    #[test]
    fn a_second_timeout_digest_is_signed_when_the_gap_changes() {
        let first = crate::v2::cert::timeout_digest(846_000, 850_950);
        let second = crate::v2::cert::timeout_digest(846_000, 852_450);
        assert_ne!(first, second, "gap is part of the timeout sig hash");
        let t = ok(&rec(), Intent::new(Kind::Timeout, 846_000, first));
        let t2 = ok(&t, Intent::new(Kind::Timeout, 846_000, second));
        assert_eq!(t2.signed[Kind::Timeout.idx()].digest, second);
        assert!(t2.seq > t.seq);
        // votes still refuse a second digest
        let v = ok(&t2, Intent::vote(846_000, d(1), 845_999, true));
        assert_eq!(
            err(&v, Intent::vote(846_000, d(3), 845_999, true)),
            Refusal::Conflict {
                kind: Kind::Vote,
                round: 846_000
            }
        );
    }

    #[test]
    fn propose_rule_is_independent_of_timeouts() {
        let t = ok(&rec(), Intent::new(Kind::Timeout, 7, d(2)));
        let p = ok(&t, Intent::new(Kind::Propose, 7, d(3)));
        assert_eq!(
            p.highest_voted_round, 0,
            "a timeout does not raise the vote bound"
        );
        assert_eq!(
            err(&p, Intent::new(Kind::Propose, 7, d(4))),
            Refusal::Conflict {
                kind: Kind::Propose,
                round: 7
            }
        );
        assert_eq!(
            err(&p, Intent::new(Kind::Propose, 6, d(4))),
            Refusal::BelowBound {
                kind: Kind::Propose,
                round: 6,
                bound: 7
            }
        );
    }

    #[test]
    fn degraded_storage_blocks_every_kind_even_a_replay() {
        let r = ok(&rec(), Intent::vote(5, d(1), 4, false));
        for c in [
            Cause::Reconciling,
            Cause::NoSpace,
            Cause::Io,
            Cause::FsyncFailed,
        ] {
            for k in [Kind::Vote, Kind::Timeout, Kind::Propose, Kind::SealV1] {
                assert_eq!(
                    decide(&r, &Intent::new(k, 5, d(1)), Durability::Degraded(c)),
                    Err(Refusal::Degraded(c))
                );
            }
        }
    }

    #[test]
    fn a_v1_seal_has_its_own_slot_and_never_bounds_a_round() {
        let r = ok(&rec(), Intent::new(Kind::SealV1, 2700, d(1)));
        assert_eq!(
            r.signed[3],
            Slot {
                round: 2700,
                digest: d(1)
            }
        );
        assert_eq!(r.highest_voted_round, 0, "a height is not a voted round");
        // the same height with another digest is refused; the first V2 round is not
        assert_eq!(
            err(&r, Intent::new(Kind::SealV1, 2700, d(2))),
            Refusal::Conflict {
                kind: Kind::SealV1,
                round: 2700
            }
        );
        let r = ok(&r, Intent::new(Kind::Propose, 1, d(3)));
        assert_eq!((r.signed[2].round, r.signed[3].round), (1, 2700));
        let r = ok(&r, Intent::vote(1, d(4), 0, true));
        assert_eq!(r.highest_voted_round, 1);
    }

    #[test]
    fn seq_saturates_instead_of_wrapping() {
        let mut a = rec();
        a.seq = u64::MAX;
        let mut o = rec();
        o.highest_tc = 9;
        assert_eq!(a.join(&o).seq, u64::MAX);
        assert!(a.observe_tc(9));
        assert_eq!(a.seq, u64::MAX);
        assert_eq!(ok(&a, Intent::new(Kind::Timeout, 10, d(2))).seq, u64::MAX);
    }

    #[test]
    fn join_holds_what_either_record_holds() {
        let a = ok(&rec(), Intent::new(Kind::Propose, 9, d(1)));
        let mut b = ok(&rec(), Intent::vote(5, d(2), 4, false));
        b.observe_tc(8);
        let j = a.join(&b);
        assert!(j.dominates(&a) && j.dominates(&b));
        assert_eq!(
            (j.signed[2].round, j.signed[0].round, j.highest_tc),
            (9, 5, 8)
        );
        assert_eq!(
            j.join(&a),
            j,
            "joining what it already holds changes nothing"
        );
        assert_eq!(j.join(&b).seq, j.seq);
    }

    #[test]
    fn decisions_only_raise_the_record() {
        let mut r = rec();
        for n in 1..40u64 {
            let kind = [Kind::Vote, Kind::Timeout, Kind::Propose][usize::try_from(n % 3).unwrap()];
            let i = Intent {
                ctx: VoteCtx {
                    qc_round: n,
                    extends_lock: true,
                },
                ..Intent::new(kind, n / 2 + 1, d(u8::try_from(n % 4).unwrap()))
            };
            if let Ok(next) = decide(&r, &i, Durability::Durable) {
                assert!(next.dominates(&r));
                r = next;
            }
        }
        assert!(r.seq > 0);
    }

    #[test]
    fn sighting_raises_and_restarts_the_fence() {
        let mut r = rec();
        let mut f = Fence::start(3);
        assert!(!f.open());
        for _ in 0..3 {
            f.tick();
        }
        assert!(f.open());
        assert!(r.sight(Kind::Vote, 9, d(1)));
        f.sighted();
        assert!(!f.open());
        assert_eq!(r.highest_voted_round, 9);
        assert!(!r.sight(Kind::Vote, 9, d(1)), "explained by the record");
        assert!(!r.sight(Kind::Vote, 4, d(2)));
        assert!(r.sight(Kind::Vote, 9, d(2)), "same round, other digest");
        // the raised record refuses what the stale one would have signed.
        assert_eq!(
            err(&r, Intent::vote(9, d(2), 8, true)),
            Refusal::Conflict {
                kind: Kind::Vote,
                round: 9
            }
        );
        assert_eq!(
            err(&r, Intent::vote(8, d(2), 7, true)),
            Refusal::BelowBound {
                kind: Kind::Vote,
                round: 8,
                bound: 9
            }
        );
    }

    const SECS: fn(u64) -> Duration = Duration::from_secs;

    /// Peers and gossip fine: the window opens after `quiet` wall seconds, however coarse the loop.
    #[test]
    fn fence_opens_after_quiet_seconds_with_peers_and_gossip() {
        let t0 = Instant::now();
        let mut f = Fence::start(120);
        assert_eq!(
            f.credit(t0, 3, Some(t0)),
            0,
            "first call only arms the clock"
        );
        for i in 1..=24 {
            // gossip heard each loop, loop 5 s apart
            let now = t0 + SECS(5 * i);
            f.credit(now, 3, Some(now));
        }
        assert!(f.open());
    }

    #[test]
    fn fence_does_not_advance_without_peers_or_gossip() {
        let t0 = Instant::now();
        let mut f = Fence::start(10);
        f.credit(t0, 3, Some(t0));
        // two peers: no credit
        assert_eq!(f.credit(t0 + SECS(4), 2, Some(t0 + SECS(4))), 0);
        // no gossip at all
        assert_eq!(f.credit(t0 + SECS(8), 5, None), 0);
        assert_eq!(f.credit(t0 + SECS(20), 5, None), 0);
        assert_eq!(f.left(), 10);
        // healthy again: only time after the first new message counts (none of the silence)
        assert_eq!(f.credit(t0 + SECS(23), 5, Some(t0 + SECS(23))), 0);
        assert_eq!(f.credit(t0 + SECS(26), 5, Some(t0 + SECS(26))), 3);
        assert_eq!(f.left(), 7);
    }

    #[test]
    fn a_long_gap_counts_its_seconds_up_to_the_gossip_limit() {
        let t0 = Instant::now();
        let mut f = Fence::start(120);
        f.credit(t0, 3, Some(t0));
        // the loop stalled 60 s; last gossip at +2 s counts until +7 s
        assert_eq!(f.credit(t0 + SECS(60), 3, Some(t0 + SECS(2))), 7);
        // the next message is 87 s after the last one: the silence is skipped, only +89..+90 counts
        assert_eq!(f.credit(t0 + SECS(90), 3, Some(t0 + SECS(89))), 1);
        assert_eq!(f.left(), 120 - 8);
    }

    #[test]
    fn a_silence_beyond_the_bridge_credits_only_the_fresh_tail_of_the_last_message() {
        let t0 = Instant::now();
        let mut f = Fence::start(100);
        assert_eq!(f.credit_bridged(t0, 3, Some(t0), SECS(10)), 0, "arms");
        let got = f.credit_bridged(t0 + SECS(30), 3, Some(t0 + SECS(30)), SECS(10));
        assert_eq!((got, f.left()), (5, 95));
    }

    /// Loop every second; `msgs` are the arrival times (s after start) of valid gossip.
    fn run(f: &mut Fence, t0: Instant, until: u64, msgs: &[u64], bridge: Duration) -> Option<u64> {
        let mut heard = None;
        for s in 0..=until {
            if msgs.contains(&s) {
                heard = Some(t0 + SECS(s));
            }
            f.credit_bridged(t0 + SECS(s), 22, heard, bridge);
            if f.open() {
                return Some(s);
            }
        }
        None
    }

    /// net2040: fenced seats make 60 s timeout rounds, so valid gossip comes in short bursts
    /// with silences of up to a timeout period. With the bridge at the timeout period the 120 s window
    /// opens at 120 s plus at most one silence; with the 5 s freshness alone it took 4-7 min.
    #[test]
    fn gossip_silences_within_the_timeout_period_count() {
        let t0 = Instant::now();
        // a burst at the start of each round: round lengths 2, 2, 60 (timeout), 2, 60, ...
        let mut msgs = vec![0];
        let mut t = 0;
        while t < 1000 {
            for gap in [2, 2, 60, 2, 60] {
                t += gap;
                msgs.push(t);
            }
        }
        let mut f = Fence::start(120);
        let opened = run(&mut f, t0, 1000, &msgs, SECS(60)).expect("opens");
        assert!((120..=180).contains(&opened), "opened at {opened} s");
        // the old 5 s rule needs several minutes for the same gossip
        let mut f = Fence::start(120);
        let old = run(&mut f, t0, 1000, &msgs, FENCE_GOSSIP_FRESH).expect("opens");
        assert!(old > 400, "old rule opened at {old} s");
    }

    #[test]
    fn steady_gossip_opens_at_the_window_plus_one_loop() {
        let t0 = Instant::now();
        let msgs: Vec<u64> = (0..=300).step_by(3).collect();
        let mut f = Fence::start(120);
        assert_eq!(run(&mut f, t0, 300, &msgs, SECS(60)), Some(120));
    }

    /// A node partitioned after its last message never opens, however long the bridge.
    #[test]
    fn a_partition_is_never_bridged() {
        let t0 = Instant::now();
        let msgs: Vec<u64> = (0..=30).step_by(2).collect();
        let mut f = Fence::start(120);
        assert_eq!(run(&mut f, t0, 1000, &msgs, SECS(60)), None);
        // the last message at +30 s counts until +35 s
        assert_eq!(f.left(), 120 - 35);
    }

    #[test]
    fn a_silence_longer_than_the_bridge_or_with_few_peers_is_skipped() {
        let t0 = Instant::now();
        let mut f = Fence::start(120);
        f.credit_bridged(t0, 3, Some(t0), SECS(60));
        assert_eq!(f.credit_bridged(t0 + SECS(30), 3, Some(t0), SECS(60)), 5);
        // next message 61 s later: only its own fresh time counts
        assert_eq!(
            f.credit_bridged(t0 + SECS(63), 3, Some(t0 + SECS(61)), SECS(60)),
            2
        );
        // a silence of 40 s inside the bridge, but a call with 2 peers in the middle breaks it
        f.credit_bridged(t0 + SECS(80), 2, Some(t0 + SECS(61)), SECS(60));
        assert_eq!(
            f.credit_bridged(t0 + SECS(101), 3, Some(t0 + SECS(101)), SECS(60)),
            0
        );
        assert_eq!(
            f.credit_bridged(t0 + SECS(104), 3, Some(t0 + SECS(101)), SECS(60)),
            3
        );
        assert_eq!(f.left(), 120 - 10);
    }

    /// Mutant sweep (safety.rs:555): a silence longer than the bridge still pays the part of the previous
    /// message's fresh time that the last call had not reached yet, then the new message's own.
    #[test]
    fn a_broken_bridge_pays_the_unpaid_fresh_tail_of_the_previous_message() {
        let t0 = Instant::now();
        let mut f = Fence::start(120);
        f.credit_bridged(t0, 3, Some(t0), SECS(10));
        // 2 s of the 5 s fresh tail of the message at t0
        assert_eq!(f.credit_bridged(t0 + SECS(2), 3, Some(t0), SECS(10)), 2);
        // next message 20 s after t0, beyond the 10 s bridge: the 3 s left of t0's tail plus
        // the 5 s of the new message; the silence from +5 s to +20 s is not paid
        assert_eq!(
            f.credit_bridged(t0 + SECS(30), 3, Some(t0 + SECS(20)), SECS(10)),
            8
        );
        assert_eq!(f.left(), 120 - 10);
    }

    /// The bridge does not weaken the sighting rule: a sighting in a silence restarts the
    /// window, and the silence before it is not credited to the new window.
    #[test]
    fn a_sighting_inside_a_silence_restarts_without_the_silence() {
        let t0 = Instant::now();
        let mut f = Fence::start(120);
        f.credit_bridged(t0, 3, Some(t0), SECS(60));
        assert_eq!(f.credit_bridged(t0 + SECS(20), 3, Some(t0), SECS(60)), 5);
        f.sighted();
        assert_eq!(f.left(), 120);
        assert_eq!(
            f.credit_bridged(t0 + SECS(40), 3, Some(t0 + SECS(40)), SECS(60)),
            0,
            "re-arms"
        );
        assert_eq!(
            f.credit_bridged(t0 + SECS(50), 3, Some(t0 + SECS(40)), SECS(60)),
            5
        );
        assert_eq!(f.left(), 115);
    }

    #[test]
    fn a_sighting_restarts_the_window_and_drops_earlier_time() {
        let t0 = Instant::now();
        let mut f = Fence::start(120);
        f.credit(t0, 3, Some(t0));
        assert_eq!(f.credit(t0 + SECS(5), 3, Some(t0 + SECS(5))), 5);
        f.sighted();
        assert_eq!(f.left(), 120);
        assert!(!f.open());
        assert_eq!(f.credit(t0 + SECS(5), 3, Some(t0 + SECS(5))), 0, "re-arms");
        assert_eq!(f.credit(t0 + SECS(9), 3, Some(t0 + SECS(9))), 4);
        assert_eq!(f.left(), 116);
    }

    #[test]
    fn a_short_read_is_a_typed_error_not_a_zero() {
        let mut r = Reader(&[1, 2, 3]);
        assert_eq!(r.u64(), Err(DecodeError::Short));
        assert_eq!(Reader(&[0; 31]).b256(), Err(DecodeError::Short));
        assert_eq!(Reader(&[]).take(1), Err(DecodeError::Short));
        let mut ok = Reader(&[1, 0, 0, 0, 0, 0, 0, 0, 9]);
        assert_eq!(ok.u64(), Ok(1));
        assert_eq!(ok.take(1), Ok(&[9][..]));
        assert_eq!(ok.take(1), Err(DecodeError::Short));
    }

    /// After a restart the stored lock is read back, and a certificate of a lower or equal round never
    /// replaces it (geth F-2026-20636).
    #[test]
    fn a_restored_lock_is_not_replaced_by_a_lock_of_a_lower_or_equal_round() {
        let lock = |round, n| BlockRef {
            hash: d(n),
            round,
            number: 100 + u64::from(n),
        };
        let mut r = rec();
        assert!(r.observe_qc(lock(9, 1), Some(lock(7, 2))));
        let mut r = SafetyRecord::decode(&r.encode()).unwrap();
        assert_eq!(r.lock_qc, Some(lock(7, 2)));
        assert!(!r.observe_qc(lock(9, 1), Some(lock(6, 3))), "lower round");
        assert!(!r.observe_qc(lock(9, 1), Some(lock(7, 4))), "equal round");
        assert_eq!(r.lock_qc, Some(lock(7, 2)));
        assert!(r.observe_qc(lock(10, 5), Some(lock(8, 6))), "higher round");
        assert_eq!(r.lock_qc, Some(lock(8, 6)));
    }
}

/// Kani harnesses for the safety-record invariants 1 to 9 (run with `ci/kani.sh`).
/// Bound: one symbolic record (every `u64` round, every digest), one or two symbolic steps; a step
/// from an arbitrary record covers every reachable record. `keccak256` is stubbed, so the codec
/// proofs cover structure, not hashing.
#[cfg(kani)]
mod proofs {
    use super::*;

    fn b256() -> B256 {
        B256::new(kani::any())
    }
    fn bref() -> BlockRef {
        BlockRef {
            hash: b256(),
            round: kani::any(),
            number: kani::any(),
        }
    }
    fn kind() -> Kind {
        match kani::any::<u8>() % 4 {
            0 => Kind::Vote,
            1 => Kind::Timeout,
            2 => Kind::Propose,
            _ => Kind::SealV1,
        }
    }
    fn record(identity: Address) -> SafetyRecord {
        let slot = || Slot {
            round: kani::any(),
            digest: b256(),
        };
        SafetyRecord {
            identity,
            seq: kani::any(),
            highest_voted_round: kani::any(),
            signed: [slot(), slot(), slot(), slot()],
            lock_qc: kani::any::<bool>().then(bref),
            highest_qc: bref(),
            highest_tc: kani::any(),
        }
    }
    fn intent() -> Intent {
        Intent {
            kind: kind(),
            round: kani::any(),
            digest: b256(),
            ctx: VoteCtx {
                qc_round: kani::any(),
                extends_lock: kani::any(),
            },
        }
    }
    /// One symbolic transition: decide, observe_qc, observe_tc, sight or join with `other`.
    fn step_with(r: &SafetyRecord, other: &SafetyRecord) -> SafetyRecord {
        match kani::any::<u8>() % 5 {
            0 => decide(r, &intent(), Durability::Durable).unwrap_or_else(|_| r.clone()),
            1 => {
                let mut n = r.clone();
                n.observe_qc(bref(), kani::any::<bool>().then(bref));
                n
            }
            2 => {
                let mut n = r.clone();
                n.observe_tc(kani::any());
                n
            }
            3 => {
                let mut n = r.clone();
                n.sight(kind(), kani::any(), b256());
                n
            }
            _ => r.join(other),
        }
    }
    fn step(r: &SafetyRecord) -> SafetyRecord {
        step_with(r, &record(r.identity))
    }
    fn covers(r: &SafetyRecord) -> bool {
        r.highest_voted_round >= r.signed[Kind::Vote.idx()].round
    }
    fn hash_stub<T: AsRef<[u8]>>(_: T) -> B256 {
        B256::ZERO
    }

    /// Invariant 1: every transition dominates its input.
    #[kani::proof]
    fn transition_dominates() {
        let r = record(Address::ZERO);
        assert!(step(&r).dominates(&r));
    }

    /// Invariant 2: one digest per (vote, propose, sealV1, round). Bound: sign, any transition, sign again.
    #[kani::proof]
    fn one_digest_per_round() {
        let r = record(Address::ZERO);
        let a = intent();
        kani::assume(a.kind != Kind::Timeout);
        let Ok(r1) = decide(&r, &a, Durability::Durable) else {
            return;
        };
        let r2 = step(&r1);
        let mut b = intent();
        b.kind = a.kind;
        b.round = a.round;
        kani::assume(b.digest != a.digest);
        assert!(decide(&r2, &b, Durability::Durable).is_err());
    }

    /// Invariant 3: no vote below a signed timeout.
    #[kani::proof]
    fn no_vote_below_timeout() {
        let r = record(Address::ZERO);
        let i = intent();
        if i.kind == Kind::Vote && decide(&r, &i, Durability::Durable).is_ok() {
            assert!(i.round >= r.signed[Kind::Timeout.idx()].round);
        }
    }

    /// Invariant 4: no timeout below a voted round (Kani found a counterexample in the same-round
    /// timeout re-sign).
    #[kani::proof]
    fn no_timeout_below_vote() {
        let r = record(Address::ZERO);
        let i = intent();
        // A same-digest retry returns the record unchanged and signs nothing new.
        let new = decide(&r, &i, Durability::Durable).is_ok_and(|n| n != r);
        if i.kind == Kind::Timeout && new {
            let bound = r.highest_voted_round.max(r.signed[Kind::Vote.idx()].round);
            assert!(i.round >= bound);
        }
    }

    /// Invariant 5: `highest_voted_round >= signed[Vote].round` is kept by every transition (a joined record
    /// is assumed to hold it too: an import that does not is a counterexample Kani found).
    #[kani::proof]
    fn voted_round_covers_vote_slot_is_kept() {
        let r = record(Address::ZERO);
        let o = record(Address::ZERO);
        kani::assume(covers(&r) && covers(&o));
        assert!(covers(&step_with(&r, &o)));
    }

    /// Invariant 5 on decode: a decoded record keeps it (Kani found a counterexample in a document
    /// without `highest_voted_round`). Bound: 339 bytes.
    #[kani::proof]
    #[kani::stub(alloy_primitives::keccak256, hash_stub)]
    fn decoded_voted_round_covers_vote_slot() {
        let b: [u8; RECORD_LEN] = kani::any();
        if let Ok(r) = SafetyRecord::decode(&b) {
            assert!(covers(&r));
        }
    }

    /// Invariant 6: encode then decode is exact.
    #[kani::proof]
    #[kani::unwind(400)]
    #[kani::stub(alloy_primitives::keccak256, hash_stub)]
    fn encode_decode_round_trip() {
        let r = record(Address::new(kani::any()));
        // decode repairs a record that breaks invariant 5, so exactness holds only for one that keeps it.
        kani::assume(covers(&r));
        assert_eq!(SafetyRecord::decode(&r.encode()), Ok(r));
    }

    /// Invariant 6: decode is total: any 339 bytes give a record or a typed error, never a panic.
    #[kani::proof]
    #[kani::stub(alloy_primitives::keccak256, hash_stub)]
    fn decode_is_total() {
        let b: [u8; RECORD_LEN] = kani::any();
        let _ = SafetyRecord::decode(&b);
    }

    /// Invariant 7: `join` dominates both inputs (Kani found a counterexample in `seq`).
    #[kani::proof]
    fn join_dominates_both() {
        let a = record(Address::ZERO);
        let b = record(Address::ZERO);
        let j = a.join(&b);
        assert!(j.dominates(&a) && j.dominates(&b));
    }

    /// Invariant 9: seq saturates at `u64::MAX` and never wraps.
    #[kani::proof]
    fn seq_saturates() {
        let mut r = record(Address::ZERO);
        r.seq = u64::MAX;
        assert_eq!(step(&r).seq, u64::MAX);
    }
}
