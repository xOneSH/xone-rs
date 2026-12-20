//! Lab only (feature `pq-profiles-lab`): verification of V2 votes, timeouts, quorum and timeout
//! certificates and proposer seals under the post-quantum signature profile row of a chain spec.
//!
//! Nothing here runs unless `ChainSpec::pq_profile()` is `Some`, and no built-in network has a row. The
//! quorum rules stay in [`super::cert`]: [`ProfileScheme`] is one more [`Scheme`], so unique signers,
//! membership and `min_signers` are the code they are today. The scheme does not call the
//! devnet hybrid code (`v2::hybrid`) and shares no byte format with it.
//!
//! One signature item is the ECDSA signature (65 bytes) then the post-quantum signature of the pair,
//! no length byte and no algorithm id: the profile names the pair, and only the exact length is taken.
//! A 65-byte classical item is refused on a chain with a profile. The six choices that no specification
//! has fixed (timeout form, leaf rule, key range, the committee a switch-round timeout is checked
//! against, order enforcement, missing inputs) are read from the profile, never fixed here.
//!
//! An input the node does not have (an epoch fact, a head) is a [`ProfileError::Pending`]: the item is
//! not counted and not scored. It never reads another block's state and never falls back to the
//! classical check.

use std::sync::Arc;

use alloy_primitives::{keccak256, Address, Bytes, B256};
use xone_chainspec::{
    ChainSpec, LeafRule as RowRule, MissingInputs, PqPair as RowPair, PqProfile, SwitchCommittee,
    TimeoutForm,
};
use xone_pq_profile::{
    msg::{Intent, Kind, LeafRule, Msg36},
    pair::PqPair,
};
use xone_primitives::{BlockInfo, ExtraFieldsV2, Header, QuorumCert, TimeoutCert};

use super::{
    bft::{Chain, EpochFacts},
    cert::{verify_qc_batched, verify_sync_info_tc_with, Scheme, Secp, TcContext},
    epoch_switch::is_epoch_switch,
    Error,
};

/// Bytes of the ECDSA half of an item.
pub const ECDSA_LEN: usize = 65;

/// Why an item, a list of items or a certificate is not taken under a profile.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    #[error("signature item of {got} bytes, the profile's pair takes exactly {want}")]
    ItemLength { got: usize, want: usize },
    #[error("{items} signature items, the committee has {cap}")]
    TooManyItems { items: usize, cap: usize },
    #[error("{0} has no row in the profile key table")]
    NoKey(Address),
    #[error("{0} has more than one row in the profile key table")]
    AmbiguousKey(Address),
    #[error("signature of {0} has no valid post-quantum half for its key row")]
    PqSignature(Address),
    #[error("leaf of {who}: {why}")]
    Leaf { who: Address, why: &'static str },
    #[error("not counted yet: {0} is not available")]
    Pending(&'static str),
    #[error("the profile's {0} is not specified yet")]
    Unspecified(&'static str),
}

/// What a verifier does with an input it lacks, as the profile says (one value today).
fn pending(p: &PqProfile, what: &'static str) -> ProfileError {
    match p.missing_inputs {
        MissingInputs::PendingNotCounted => ProfileError::Pending(what),
    }
}

fn lib_pair(p: RowPair) -> PqPair {
    match p {
        RowPair::EcdsaLeanXmss => PqPair::EcdsaLeanXmss,
        RowPair::EcdsaLeanXmss160 => PqPair::EcdsaLeanXmss160,
        RowPair::EcdsaMlDsa65 => PqPair::EcdsaMlDsa65,
        RowPair::EcdsaFalcon512 => PqPair::EcdsaFalcon512,
        RowPair::EcdsaFalcon1024 => PqPair::EcdsaFalcon1024,
    }
}

/// Bytes of one signature item of the profile's pair: the ECDSA half and the post-quantum half.
pub fn item_len(p: &PqProfile) -> usize {
    ECDSA_LEN + p.pair.sizes().1
}

/// The size gate that runs before any signature is read: at most `committee` items, and every one of
/// exactly [`item_len`] bytes. A certificate that fails it costs no verification.
pub fn precheck(p: &PqProfile, sigs: &[Bytes], committee: usize) -> Result<(), ProfileError> {
    if sigs.len() > committee {
        return Err(ProfileError::TooManyItems {
            items: sigs.len(),
            cap: committee,
        });
    }
    let want = item_len(p);
    match sigs.iter().find(|s| s.len() != want) {
        Some(s) => Err(ProfileError::ItemLength { got: s.len(), want }),
        None => Ok(()),
    }
}

/// One message's verifier: the profile and the typed intent the item must have signed. It checks one
/// item at a time, in this order: exact length, ECDSA recovery over keccak256 of the preimage, the key
/// row of that address, the post-quantum verify over the 36-byte message, and for leanXMSS the carried
/// leaf (equal to the rule's leaf, inside the row's range, not 0). The `digest` argument of
/// [`Scheme::recover`] is the classical one and is not read.
#[derive(Debug, Clone)]
pub struct ProfileScheme<'a> {
    profile: &'a PqProfile,
    /// The rows of the key set in force in the intent's epoch ([`PqProfile::keyset_at`]).
    keys: &'a [xone_chainspec::PqKeyRow],
    /// The leaf rule of that key set (its own origin round).
    row_rule: RowRule,
    /// The intent as it is signed: the profile's own fields are written over the caller's, and a
    /// round-only timeout has its head fields zeroed.
    intent: Intent,
    msg: Msg36,
    /// `(epoch_len, gap_len)` for the stride-4 leaf rule; unread by stride 3.
    geometry: Option<(u64, u64)>,
}

impl<'a> ProfileScheme<'a> {
    /// `intent` gives kind, chain id, genesis, round, epoch, gap and payload. Profile id, fork id and the
    /// key-set version and hash come from `profile`, so a caller cannot sign for another profile. The
    /// key set is the one in force in the intent's epoch: one epoch, one key set.
    pub fn new(profile: &'a PqProfile, intent: &Intent) -> Self {
        let ks = profile.keyset_at(intent.epoch);
        let mut i = Intent {
            profile_id: profile.profile_id,
            fork_id: profile.fork_id,
            keyset_version: ks.keyset_version,
            keyset_hash: ks.keyset_hash.0,
            ..*intent
        };
        if i.kind == Kind::Timeout && profile.timeout_form == TimeoutForm::RoundOnly {
            i = i.round_only_timeout(profile.profile_id);
        }
        Self {
            profile,
            keys: ks.keys,
            row_rule: ks.leaf_rule,
            msg: i.msg36(),
            intent: i,
            geometry: None,
        }
    }

    /// The epoch length and the gap (blocks from a switch block to its gap block) that the stride-4
    /// leaf rule reads. A stride-4 profile refuses every item until it is given.
    pub fn with_geometry(mut self, epoch_len: u64, gap_len: u64) -> Self {
        self.geometry = Some((epoch_len, gap_len));
        self
    }

    /// The 36 bytes the post-quantum half signs.
    pub fn msg36(&self) -> Msg36 {
        self.msg
    }

    /// The intent as it is signed (the signer's leaf log takes it as it is).
    pub(crate) fn intent(&self) -> &Intent {
        &self.intent
    }

    /// The profile's leaf rule with the geometry this scheme was given (the signer's leaf log reads it).
    pub(crate) fn leaf_rule(&self) -> Result<LeafRule, ProfileError> {
        match self.row_rule {
            RowRule::CarriedCounter => Err(ProfileError::Unspecified("carried-counter leaf rule")),
            RowRule::Fixed {
                origin_round,
                stride,
            } => {
                let (epoch_len, gap_len) = match (stride, self.geometry) {
                    (_, Some(g)) => g,
                    (3, None) => (1, 0),
                    (_, None) => {
                        return Err(ProfileError::Unspecified("epoch geometry for stride 4"))
                    }
                };
                Ok(LeafRule {
                    origin_round,
                    stride: u64::from(stride),
                    epoch_len,
                    gap_len,
                })
            }
        }
    }

    fn item(&self, sig: &[u8]) -> Result<Address, Error> {
        let p = self.profile;
        let want = item_len(p);
        if sig.len() != want {
            return Err(ProfileError::ItemLength {
                got: sig.len(),
                want,
            }
            .into());
        }
        let (ecdsa, pq) = sig.split_at(ECDSA_LEN);
        // the ECDSA half signs keccak256 of the preimage, which is the first 32 bytes of the message
        let who = Secp.recover(&B256::from_slice(&self.msg[..32]), ecdsa)?;
        let mut rows = self.keys.iter().filter(|r| r.address == who);
        let row = rows.next().ok_or(ProfileError::NoKey(who))?;
        if rows.next().is_some() {
            return Err(ProfileError::AmbiguousKey(who).into());
        }
        let carried = lib_pair(p.pair)
            .verify(&row.public_key, &self.msg, self.intent.kind, pq)
            .ok_or(ProfileError::PqSignature(who))?;
        if p.pair.stateful() {
            let leaf = |why| ProfileError::Leaf { who, why };
            let carried = carried.ok_or(leaf("no leaf carried"))?;
            let rule = self.leaf_rule()?.leaf(&self.intent);
            if rule != Ok(carried) {
                return Err(leaf("not the leaf of the rule").into());
            }
            let (lo, hi) = row.leaves.ok_or(leaf("the key row has no leaf range"))?;
            if !(lo..=hi).contains(&carried) {
                return Err(leaf("outside the key row's range").into());
            }
            if carried == 0 {
                return Err(leaf("leaf 0 is the proof of possession").into());
            }
        } else if carried.is_some() {
            return Err(ProfileError::PqSignature(who).into());
        }
        Ok(who)
    }
}

impl Scheme for ProfileScheme<'_> {
    fn recover(&self, _digest: &B256, sig: &[u8]) -> Result<Address, Error> {
        self.item(sig)
    }
}

/// The epoch number of `round`: `switch_epoch + round / epoch`, as `is_epoch_switch` counts it. `None`
/// when the chain has no V2 section or a zero epoch.
pub fn epoch_number(spec: &ChainSpec, round: u64) -> Option<u64> {
    let v2 = spec.xdpos.v2.as_ref()?;
    v2.switch_epoch
        .checked_add(round.checked_div(spec.xdpos.epoch)?)
}

/// A vote of `info` in the epoch of `gap`: payload is keccak256 of the RLP of the block info.
pub fn vote_intent(spec: &ChainSpec, info: &BlockInfo, gap: u64, epoch: u64) -> Intent {
    base(
        spec,
        Kind::Vote,
        info.round,
        epoch,
        gap,
        keccak256(alloy_rlp::encode(info)),
    )
}

/// A timeout of `round`: the payload is zero. The profile's timeout form decides whether epoch and gap
/// are signed (see [`ProfileScheme::new`]).
pub fn timeout_intent(spec: &ChainSpec, round: u64, gap: u64, epoch: u64) -> Intent {
    base(spec, Kind::Timeout, round, epoch, gap, B256::ZERO)
}

/// A proposer seal: the payload is the V2 seal hash of the header.
pub fn seal_intent(spec: &ChainSpec, round: u64, gap: u64, epoch: u64, seal_hash: B256) -> Intent {
    base(spec, Kind::Seal, round, epoch, gap, seal_hash)
}

fn base(spec: &ChainSpec, kind: Kind, round: u64, epoch: u64, gap: u64, payload: B256) -> Intent {
    Intent {
        kind,
        chain_id: spec.chain_id,
        genesis: spec.genesis_hash.0,
        // the scheme writes the profile's own fields over these
        fork_id: 0,
        profile_id: 0,
        round,
        epoch,
        gap,
        keyset_version: 0,
        keyset_hash: [0; 32],
        payload: payload.0,
    }
}

/// The scheme of `intent` on `spec`, with the chain's epoch geometry.
pub fn scheme<'a>(spec: &'a ChainSpec, p: &'a PqProfile, intent: &Intent) -> ProfileScheme<'a> {
    ProfileScheme::new(p, intent).with_geometry(spec.xdpos.epoch, spec.xdpos.gap)
}

/// The committee a timeout is checked against, and its epoch number.
#[derive(Debug, Clone)]
pub struct Committee {
    pub epoch: u64,
    pub facts: Arc<EpochFacts>,
}

/// The committee context of a timeout of `round`, by the profile: the epoch of the verifier's chain head
/// (`HeadView`) or the epoch that holds the round (`FromRound`). Outside a switch round the two are the
/// same epoch. A fact the chain cannot give is [`ProfileError::Pending`].
pub fn timeout_committee<C: Chain>(
    c: &C,
    spec: &ChainSpec,
    p: &PqProfile,
    round: u64,
) -> Result<Committee, ProfileError> {
    let lack = |what| pending(p, what);
    match p.switch_committee {
        SwitchCommittee::HeadView => {
            let head = c.head().ok_or_else(|| lack("the chain head"))?;
            Ok(Committee {
                epoch: timeout_epoch(spec, p, round, Some(head.round))?,
                facts: c.epoch(&head.hash).map_err(|_| lack("the head's epoch"))?,
            })
        }
        SwitchCommittee::FromRound => Ok(Committee {
            epoch: timeout_epoch(spec, p, round, None)?,
            facts: c
                .epoch_of_round(round)
                .map_err(|_| lack("the round's epoch"))?,
        }),
    }
}

/// The epoch number a timeout of `round` is signed and checked for, by the profile: that of the round of
/// the chain head (`HeadView`, `head_round` is that round) or of `round` itself (`FromRound`). The one
/// function the verifier ([`timeout_committee`]) and the signer both use.
pub fn timeout_epoch(
    spec: &ChainSpec,
    p: &PqProfile,
    round: u64,
    head_round: Option<u64>,
) -> Result<u64, ProfileError> {
    let lack = |what| pending(p, what);
    match p.switch_committee {
        SwitchCommittee::HeadView => {
            epoch_number(spec, head_round.ok_or_else(|| lack("the chain head"))?)
                .ok_or_else(|| lack("the head's epoch number"))
        }
        SwitchCommittee::FromRound => {
            epoch_number(spec, round).ok_or_else(|| lack("the round's epoch number"))
        }
    }
}

/// The scheme of a vote of `info` on a chain with a profile row. `Ok(None)`: the chain has none, the
/// caller keeps its own scheme. `Err`: pending, not counted, not scored.
pub fn vote_scheme<'a, C: Chain>(
    c: &'a C,
    info: &BlockInfo,
    gap: u64,
) -> Result<Option<ProfileScheme<'a>>, ProfileError> {
    let Some((spec, p)) = chain_profile(c) else {
        return Ok(None);
    };
    let epoch =
        epoch_number(spec, info.round).ok_or_else(|| pending(p, "the vote's epoch number"))?;
    Ok(Some(scheme(spec, p, &vote_intent(spec, info, gap, epoch))))
}

/// The scheme of a timeout of `round` with `gap`, as [`vote_scheme`].
pub fn timeout_scheme<'a, C: Chain>(
    c: &'a C,
    round: u64,
    gap: u64,
) -> Result<Option<ProfileScheme<'a>>, ProfileError> {
    let Some((spec, p)) = chain_profile(c) else {
        return Ok(None);
    };
    let epoch = timeout_committee(c, spec, p, round)?.epoch;
    Ok(Some(scheme(
        spec,
        p,
        &timeout_intent(spec, round, gap, epoch),
    )))
}

fn chain_profile<C: Chain>(c: &C) -> Option<(&ChainSpec, &PqProfile)> {
    let spec = c.pq_profile()?;
    Some((spec, spec.pq_profile()?))
}

/// A quorum certificate under the profile: the size gate, then the signatures of
/// [`super::cert::verify_qc_batched`] (recovered up front on worker threads), then membership, count-once
/// and `min_signers` as today. `masternodes` are those of the epoch of the QC's block.
pub fn verify_qc(
    spec: &ChainSpec,
    p: &PqProfile,
    qc: &QuorumCert,
    masternodes: &[Address],
    threshold: f64,
) -> Result<(), Error> {
    let r = verify_qc_unrecorded(spec, p, qc, masternodes, threshold);
    super::pq_metrics::record_qc(&r, &qc.signatures);
    r
}

fn verify_qc_unrecorded(
    spec: &ChainSpec,
    p: &PqProfile,
    qc: &QuorumCert,
    masternodes: &[Address],
    threshold: f64,
) -> Result<(), Error> {
    if masternodes.is_empty() {
        return Err(Error::NoMasternodes);
    }
    precheck(p, &qc.signatures, masternodes.len())?;
    let info = &qc.proposed_block_info;
    let epoch =
        epoch_number(spec, info.round).ok_or_else(|| pending(p, "the QC's epoch number"))?;
    let s = scheme(spec, p, &vote_intent(spec, info, qc.gap_number, epoch));
    verify_qc_batched(&s, qc, masternodes, threshold)
}

/// A timeout certificate under the profile; `epoch` is the epoch number of the committee in `ctx` (see
/// [`timeout_committee`]). The blank bootstrap TC passes as in `verify_sync_info_tc`.
pub fn verify_tc(
    spec: &ChainSpec,
    p: &PqProfile,
    tc: &TimeoutCert,
    ctx: &TcContext<'_>,
    epoch: u64,
) -> Result<(), Error> {
    let r = verify_tc_unrecorded(spec, p, tc, ctx, epoch);
    super::pq_metrics::record_tc(&r, &tc.signatures, super::cert::is_blank_tc(tc));
    r
}

fn verify_tc_unrecorded(
    spec: &ChainSpec,
    p: &PqProfile,
    tc: &TimeoutCert,
    ctx: &TcContext<'_>,
    epoch: u64,
) -> Result<(), Error> {
    if !super::cert::is_blank_tc(tc) {
        precheck(p, &tc.signatures, ctx.masternodes.len())?;
    }
    let s = scheme(
        spec,
        p,
        &timeout_intent(spec, tc.round, tc.gap_number, epoch),
    );
    verify_sync_info_tc_with(&s, tc, ctx)
}

/// The proposer of a V2 header sealed under the profile. The seal is signed for the epoch number of
/// the header's round and the gap of the header's epoch (`parent_epoch_switch` is the switch block of
/// the parent's epoch, used when the header itself is not a switch block).
pub fn seal_signer(
    spec: &ChainSpec,
    p: &PqProfile,
    h: &Header,
    extra: &ExtraFieldsV2,
    parent_epoch_switch: u64,
) -> Result<Address, Error> {
    let gap = seal_gap(spec, h, extra, parent_epoch_switch)?;
    let epoch =
        epoch_number(spec, extra.round).ok_or_else(|| pending(p, "the header's epoch number"))?;
    let intent = seal_intent(spec, extra.round, gap, epoch, spec.v2_sig_hash(h));
    scheme(spec, p, &intent).recover(&B256::ZERO, &h.validator)
}

/// The gap a seal of `h` is signed for: that of the epoch of the header, `parent_epoch_switch` being
/// the switch block of the parent's epoch (used when `h` is not itself a switch block). The one function
/// the verifier ([`seal_signer`]) and the proposer's signer both use.
pub fn seal_gap(
    spec: &ChainSpec,
    h: &Header,
    extra: &ExtraFieldsV2,
    parent_epoch_switch: u64,
) -> Result<u64, Error> {
    let x = &spec.xdpos;
    let v2 = x.v2.as_ref().ok_or(Error::NoV2)?;
    let switch = match is_epoch_switch(v2, x.epoch, h.number, Some(extra))?.0 {
        true => h.number,
        false => parent_epoch_switch,
    };
    let base = switch - switch.checked_rem(x.epoch).unwrap_or(0);
    Ok(base.saturating_sub(x.gap))
}
