//! Running the effects of one step of the machine (the driver's half of `spec/consensus/v2-bft-vote-path.md`):
//! the one place where `PersistIntent`, `Sign` and `Send` meet the safety unit. The unit writes the record and
//! signs in one call, in that order ([`Sealer::sign_joined`]); a `Send` carries the signature of the `Sign`
//! before it. Every other effect is handed back to the caller to send, store or schedule.

use std::time::Duration;

use alloy_primitives::{Address, B256};
use xone_primitives::{SyncInfo, Timeout, Vote};

use super::{Bft, Effect, Offence, Outbound, Peer};

/// One vote equivocation: signer, round, the two block hashes and both signed votes.
pub type Equivocated = (
    Address,
    u64,
    B256,
    B256,
    Box<(xone_primitives::Vote, xone_primitives::Vote)>,
);
use crate::{
    unit::{Sealer, UnitError},
    v2::{
        cert::Scheme,
        commit::Link,
        forensics::Proof,
        safety::{Intent, Kind, Refusal},
    },
};

/// What a step asks of the world, signed.
#[derive(Debug, Default)]
pub struct Driven {
    pub votes: Vec<Vote>,
    pub timeouts: Vec<Timeout>,
    pub sync_infos: Vec<SyncInfo>,
    /// `(round, minePeriod)` of every round entered.
    pub rounds: Vec<(u64, u64)>,
    pub commits: Vec<Link>,
    /// The last timer to set, if any.
    pub timer: Option<(u64, Duration)>,
    pub stores: Vec<SyncInfo>,
    pub scores: Vec<(Peer, Offence)>,
    pub proofs: Vec<Proof>,
    /// `(signer, round, first block, second block)` of each double vote.
    /// `(signer, round, first, second, both votes)`.
    pub equivocations: Vec<Equivocated>,
    pub refused: Vec<(Kind, Refusal)>,
    /// The round of a signature the quiet window refused (`UnitError::FenceClosed`). Only that signature and
    /// its message are skipped: the timer and every other effect still run (geth `countdown.Reset` restarts
    /// the timer whether or not a timeout was sent).
    pub fenced: Option<u64>,
}

/// Runs `fx`, the effects of `bft.step`, against the unit. An error is a failed write or a failed signature:
/// the caller stops (ADR-010 section 6), and nothing after the failure was sent. A signature the closed quiet
/// window refuses is not an error: it is skipped with its message and noted in [`Driven::fenced`].
pub fn drive<S: Scheme, U: Sealer>(
    bft: &Bft<S>,
    unit: &mut U,
    fx: Vec<Effect>,
) -> Result<Driven, UnitError> {
    let mut out = Driven::default();
    let mut signed: Option<(Intent, xone_primitives::Signature)> = None;
    let mut fx = fx.into_iter().peekable();
    while let Some(e) = fx.next() {
        match e {
            // the unit joins this record into its own and writes it before the signature exists
            Effect::PersistIntent { .. } => {}
            // the message follows its `Sign` (`Bft::authorize`); a hybrid unit signs its bytes
            Effect::Sign(i) => {
                // lab only: under a signature profile the typed action of the message follows its `Sign`
                #[cfg(feature = "pq-profiles-lab")]
                if let Some(t) = typed(fx.peek()) {
                    match unit.sign_typed(i, &t, &payload(fx.peek()), Some(bft.record())) {
                        Ok(s) => signed = Some((i, s)),
                        Err(UnitError::FenceClosed) => out.fenced = Some(i.round),
                        Err(e) => return Err(e),
                    }
                    continue;
                }
                match unit.sign_payload(i, &payload(fx.peek()), Some(bft.record())) {
                    Ok(s) => signed = Some((i, s)),
                    Err(UnitError::FenceClosed) => out.fenced = Some(i.round),
                    Err(e) => return Err(e),
                }
            }
            Effect::Send(o) => match (o, signed.take()) {
                (Outbound::Vote { info, gap }, Some((_, s))) => out.votes.push(Vote {
                    proposed_block_info: info,
                    signature: s.bytes,
                    gap_number: gap,
                }),
                (Outbound::Timeout { round, gap }, Some((_, s))) => out.timeouts.push(Timeout {
                    round,
                    signature: s.bytes,
                    gap_number: gap,
                }),
                (Outbound::SyncInfo(s), _) => out.sync_infos.push(s),
                // the message of the signature the fence refused
                (Outbound::Vote { .. } | Outbound::Timeout { .. }, None)
                    if out.fenced.is_some() => {}
                _ => return Err(UnitError::Sign("a message without its signature".into())),
            },
            Effect::SetTimer { token, after } => out.timer = Some((token, after)),
            Effect::AdvanceRound { round, mine_period } => out.rounds.push((round, mine_period)),
            Effect::Commit(l) => out.commits.push(l),
            Effect::Store(s) => out.stores.push(s),
            Effect::ScorePeer { peer, offence } => out.scores.push((peer, offence)),
            Effect::Forensics(p) => out.proofs.push(p),
            Effect::Equivocation {
                signer,
                round,
                first,
                second,
                votes,
            } => out
                .equivocations
                .push((signer, round, first, second, votes)),
            Effect::Refused { kind, why } => out.refused.push((kind, why)),
        }
    }
    Ok(out)
}

/// The typed action of the message that follows a `Sign` (lab only, `pq-profiles-lab`): the vote or
/// timeout the signature is for. `None` for anything else.
#[cfg(feature = "pq-profiles-lab")]
fn typed(next: Option<&Effect>) -> Option<crate::v2::profile_sign::Typed> {
    use crate::v2::profile_sign::Typed;
    match next {
        Some(Effect::Send(Outbound::Vote { info, gap })) => Some(Typed::Vote {
            info: info.clone(),
            gap: *gap,
        }),
        Some(Effect::Send(Outbound::Timeout { round, gap })) => Some(Typed::Timeout {
            round: *round,
            gap: *gap,
        }),
        _ => None,
    }
}

/// The bytes the digest of a vote or timeout message hashes (`cert::vote_payload` /
/// `cert::timeout_payload`); empty for anything else.
/// Built only with `pq-devnet` or `pq-profiles-lab`: a classical unit ignores the payload.
fn payload(next: Option<&Effect>) -> Vec<u8> {
    #[cfg(not(any(feature = "pq-devnet", feature = "pq-profiles-lab")))]
    {
        let _ = next;
        Vec::new()
    }
    #[cfg(any(feature = "pq-devnet", feature = "pq-profiles-lab"))]
    match next {
        Some(Effect::Send(Outbound::Vote { info, gap })) => {
            crate::v2::cert::vote_payload(info, *gap)
        }
        Some(Effect::Send(Outbound::Timeout { round, gap })) => {
            crate::v2::cert::timeout_payload(*round, *gap)
        }
        _ => Vec::new(),
    }
}
