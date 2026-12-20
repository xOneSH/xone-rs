//! The typed consensus message and the leaf rule. Both halves of a hybrid signature, and both
//! candidate schemes, authenticate the same 36 bytes. This is a re-implementation of the lab
//! contract; `tests/vectors.rs` runs it against the lab's known-answer files so the two cannot drift.

use alloy_primitives::keccak256;

/// The fixed 36-byte message: 32 bytes of Keccak-256 of the preimage, a 3-byte profile trailer
/// and the kind code.
pub type Msg36 = [u8; 36];

/// Trailer bytes 0..3: profile magic `X`, `D` and the profile version. Byte 3 is the kind code.
pub const TRAILER_MAGIC: [u8; 3] = [0x58, 0x44, 0x01];

/// A consensus signature kind. Code 4 (proof of possession) is reserved and is not a consensus
/// kind: [`Kind::from_code`] refuses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Vote,
    Timeout,
    Seal,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::Vote, Kind::Timeout, Kind::Seal];

    pub const fn code(self) -> u8 {
        match self {
            Kind::Vote => 1,
            Kind::Timeout => 2,
            Kind::Seal => 3,
        }
    }

    pub fn from_code(c: u8) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.code() == c)
    }

    /// Domain tag, also the ML-DSA context string.
    pub const fn tag(self) -> &'static [u8] {
        match self {
            Kind::Vote => b"xone-pq/v1/vote",
            Kind::Timeout => b"xone-pq/v1/timeout",
            Kind::Seal => b"xone-pq/v1/seal",
        }
    }
}

/// The typed consensus intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Intent {
    pub kind: Kind,
    pub chain_id: u64,
    pub genesis: [u8; 32],
    pub fork_id: u32,
    pub profile_id: u32,
    pub round: u64,
    pub epoch: u64,
    pub gap: u64,
    pub keyset_version: u32,
    pub keyset_hash: [u8; 32],
    /// Vote: hash of the block info. Seal: hash of the sealed header. Timeout: zero.
    pub payload: [u8; 32],
}

impl Intent {
    /// Fixed big-endian layout. The tag length is a prefix, so no two kinds share a preimage.
    pub fn preimage(&self) -> Vec<u8> {
        let tag = self.kind.tag();
        let mut v = Vec::with_capacity(1 + tag.len() + 1 + 8 + 32 + 4 + 4 + 8 * 3 + 4 + 32 + 32);
        // the three tags are below 256 bytes: a const assertion in the tests pins it
        v.push(u8::try_from(tag.len()).unwrap_or(u8::MAX));
        v.extend_from_slice(tag);
        v.push(self.kind.code());
        v.extend_from_slice(&self.chain_id.to_be_bytes());
        v.extend_from_slice(&self.genesis);
        v.extend_from_slice(&self.fork_id.to_be_bytes());
        v.extend_from_slice(&self.profile_id.to_be_bytes());
        v.extend_from_slice(&self.epoch.to_be_bytes());
        v.extend_from_slice(&self.round.to_be_bytes());
        v.extend_from_slice(&self.gap.to_be_bytes());
        v.extend_from_slice(&self.keyset_version.to_be_bytes());
        v.extend_from_slice(&self.keyset_hash);
        v.extend_from_slice(&self.payload);
        v
    }

    /// The 36 bytes the post-quantum half signs.
    pub fn msg36(&self) -> Msg36 {
        let mut m = [0u8; 36];
        m[..32].copy_from_slice(keccak256(self.preimage()).as_slice());
        m[32..35].copy_from_slice(&TRAILER_MAGIC);
        m[35] = self.kind.code();
        m
    }

    /// The round-only timeout form: every field a signer reads from its head view (epoch, gap,
    /// key-set version and hash, payload) is zero, so two head views in one round sign the same
    /// bytes. It keeps the kind, chain id, genesis, fork id and round, and takes the profile id
    /// of the form from the caller: that id is a parameter of the profile, not a constant here.
    pub fn round_only_timeout(&self, profile_id: u32) -> Intent {
        Intent {
            kind: Kind::Timeout,
            profile_id,
            epoch: 0,
            gap: 0,
            keyset_version: 0,
            keyset_hash: [0; 32],
            payload: [0; 32],
            ..*self
        }
    }
}

/// The trailer check a verifier runs on rebuilt bytes before any signature check.
pub fn trailer_ok(m: &Msg36, kind: Kind) -> bool {
    m[32..35] == TRAILER_MAGIC && m[35] == kind.code()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafError {
    BeforeOrigin,
    UnassignedSlot,
    Overflow,
    PastLastLeaf,
    OutsideKeyRange,
}

/// `leaf = 1 + stride * (round - origin_round) + slot`. Leaf 0 is the proof of possession and no
/// consensus message maps to it. Checked arithmetic only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafRule {
    pub origin_round: u64,
    /// 3: vote 0, timeout 1, seal 2. 4: vote 0, timeout 1 or 2 by the parity of the gap index,
    /// seal 3.
    pub stride: u64,
    pub epoch_len: u64,
    /// Blocks between a switch block and its gap block (450 on XDPoS).
    pub gap_len: u64,
}

impl LeafRule {
    /// The slot of `kind`; `gap` matters only for the timeout under stride 4.
    pub fn slot(&self, kind: Kind, gap: u64) -> u64 {
        match (self.stride, kind) {
            (_, Kind::Vote) => 0,
            (3, Kind::Timeout) => 1,
            (3, Kind::Seal) => 2,
            (_, Kind::Timeout) => 1 + self.gap_index(gap) % 2,
            (_, Kind::Seal) => 3,
        }
    }

    /// Gap index derived from the signed gap alone, `(gap + gap_len) / epoch_len`, as a quotient
    /// plus a carry so no `u64` gap can overflow. A zero `epoch_len` gives index 0.
    fn gap_index(&self, gap: u64) -> u64 {
        let Some(q) = gap.checked_div(self.epoch_len) else {
            return 0;
        };
        let carry = (gap % self.epoch_len).saturating_add(self.gap_len) / self.epoch_len;
        q.saturating_add(carry)
    }

    pub fn leaf_for_slot(&self, round: u64, slot: u64) -> Result<u32, LeafError> {
        if slot >= self.stride {
            return Err(LeafError::UnassignedSlot);
        }
        let d = round
            .checked_sub(self.origin_round)
            .ok_or(LeafError::BeforeOrigin)?;
        let leaf = d
            .checked_mul(self.stride)
            .and_then(|x| x.checked_add(1))
            .and_then(|x| x.checked_add(slot))
            .ok_or(LeafError::Overflow)?;
        u32::try_from(leaf).map_err(|_| LeafError::PastLastLeaf)
    }

    pub fn leaf(&self, i: &Intent) -> Result<u32, LeafError> {
        self.leaf_for_slot(i.round, self.slot(i.kind, i.gap))
    }

    /// The last round whose every slot is at or below `last_leaf`, so a key whose range ends there
    /// can still sign each kind; `None` when not even the origin round fits. Under this rule every
    /// validator shares the range, so the whole committee stops signing after this round.
    pub fn last_round(&self, last_leaf: u32) -> Option<u64> {
        // the highest leaf of round r is stride * (r - origin + 1)
        (u64::from(last_leaf) / self.stride)
            .checked_sub(1)
            .and_then(|k| self.origin_round.checked_add(k))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_round_is_the_last_with_every_slot_in_range() {
        for (stride, last) in [(3u64, 1024u32), (3, 3), (4, 1024), (4, 4097), (3, 131_073)] {
            let r = LeafRule {
                origin_round: 1,
                stride,
                epoch_len: 900,
                gap_len: 450,
            };
            let end = r.last_round(last).unwrap();
            let max = |round| r.leaf_for_slot(round, stride - 1).unwrap();
            assert!(max(end) <= last, "stride {stride} last {last}");
            assert!(max(end + 1) > last, "stride {stride} last {last}");
        }
        let r = LeafRule {
            origin_round: 1,
            stride: 3,
            epoch_len: 1,
            gap_len: 0,
        };
        assert_eq!(r.last_round(1024), Some(341));
        assert_eq!(r.last_round(2), None);
    }
}
