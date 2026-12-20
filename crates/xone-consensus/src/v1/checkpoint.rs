//! The masternode list of a V1 checkpoint header (every `Epoch` blocks).
//!
//! Where the list comes from, in geth-XDC order:
//! 1. at the gap block (`number % epoch == epoch - gap`), `UpdateMasternodesV1` reads every
//!    candidate of the 0x88 contract with its cap from the state after that block, sorts them by
//!    cap with the frozen quicksort, keeps the first `maxMasternodes` and stores them as the
//!    snapshot's signer set (`consensus/XDPoS/xdpos.go:2135-2211`);
//! 2. at the checkpoint, `Prepare` takes `snap.GetSigners()` (ascending by address,
//!    `consensus/XDPoS/snapshot.go:249-263`), removes the penalties of this epoch and then those
//!    kept in the `Penalties` field of the checkpoints of the previous `LimitPenaltyEpoch` epochs
//!    (`xdpos.go:1439-1476`) and writes the rest into `extraData` in that order.
//!
//! So the cap decides which candidates are in; the order in the header is by address.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, U256};
use xone_primitives::EXTRA_SEAL;

use super::gosort::sort_slice;
use crate::penalty::same_set;
use crate::verify::HeaderError;

/// Length of the vanity prefix of `extraData` (geth `extraVanity`).
pub const EXTRA_VANITY: usize = 32;
/// geth `MaxMasternodes` (`consensus/XDPoS/constants.go:41`).
pub const MAX_MASTERNODES: u64 = 18;
/// geth `LimitPenaltyEpoch` (`consensus/XDPoS/constants.go:44`).
pub const LIMIT_PENALTY_EPOCH: u64 = 4;

/// geth `common.IsIgnoreSignerCheckBlock` (`common/constants.mainnet.go:37-42`,
/// `common/constants.all.go:108-110`): the V1 checkpoints whose `extraData` masternode list is
/// exempted from the signer-set check. At these block numbers geth's `checkSignersOnCheckpoint`
/// returns `nil` before it compares the header list to the snapshot (canonical
/// `engine_v1/engine.go:276`), so the list is accepted unconditionally.
///
/// They are pinned because the masternode set the historical producer wrote cannot be reproduced
/// by a strict re-election: at these gaps the 0x88 candidates tie on cap in a block large enough
/// to straddle the masternode cap, and the order of the tied candidates among the kept and the
/// dropped depends on the exact unstable `sort.Slice` run of the producer (verified for mainnet
/// 27,307,800: 37 candidates share a cap of 10,000,000 XDC at the 108 cut, and the kept 7 match
/// the geth-era run, not a re-sort). The set is identical on mainnet (50), Apothem (51) and devnet
/// (551); `local` carries an empty list, as do non-XDPoS chains.
pub fn is_ignore_signer_check_block(chain_id: u64, number: u64) -> bool {
    matches!(chain_id, 50 | 51 | 551)
        && matches!(number, 1_032_300 | 1_033_200 | 27_307_800 | 28_270_800)
}

/// geth `extractAddressFromBytes` (`xdpos.go:2720`) without its all-or-nothing length check: a
/// trailing partial address is dropped, as `contracts.ExtractAddressFromBytes` does.
pub fn addresses(bytes: &[u8]) -> Vec<Address> {
    bytes
        .as_chunks::<20>()
        .0
        .iter()
        .copied()
        .map(Address::from)
        .collect()
}

/// The masternodes in the `extraData` of a V1 checkpoint (`GetMasternodesFromCheckpointHeader`,
/// `xdpos.go:2122-2127`): between the 32 byte vanity and the 65 byte seal.
pub fn masternodes_of(extra: &[u8]) -> Result<Vec<Address>, HeaderError> {
    let end = extra
        .len()
        .checked_sub(EXTRA_SEAL)
        .ok_or(HeaderError::MissingSignature)?;
    let list = extra
        .get(EXTRA_VANITY..end)
        .ok_or(HeaderError::MissingVanity)?;
    Ok(addresses(list))
}

/// geth `UpdateMasternodes` (`xdpos.go:2163-2174`): the limit of the gap block `gap_number`.
/// `max_v2` is `XDPoS.maxMasternodesV2` of the chain, else the network constant.
pub fn max_masternodes(
    gap_number: u64,
    tip_increase: Option<u64>,
    switch_block: Option<u64>,
    max_v2: u64,
) -> u64 {
    let raised = tip_increase.is_some_and(|t| gap_number >= t)
        || switch_block.is_some_and(|s| gap_number > s);
    if raised {
        max_v2
    } else {
        MAX_MASTERNODES
    }
}

/// The candidates `UpdateMasternodesV1` keeps, in cap order: sorted by cap, largest first, with
/// geth's frozen comparator `Cmp(...) >= 0` (`xdpos.go:2148-2150`), cut at `max`. No candidate is
/// a typed error (`xdpos.go:2143`).
pub fn select_candidates(
    candidates: &[(Address, U256)],
    max: u64,
) -> Result<Vec<Address>, HeaderError> {
    if candidates.is_empty() {
        return Err(HeaderError::MissingCandidates);
    }
    let mut sorted = candidates.to_vec();
    sort_slice(&mut sorted, |a, b| a.1 >= b.1);
    Ok(sorted
        .into_iter()
        .take(usize::try_from(max).unwrap_or(usize::MAX))
        .map(|(a, _)| a)
        .collect())
}

/// The masternodes a checkpoint header must carry, in header order: the candidates kept by
/// [`select_candidates`], minus `penalties`, ascending by address. `penalties` is
/// [`checkpoint_penalties`]. An empty result is a typed error.
pub fn checkpoint_masternodes(
    candidates: &[(Address, U256)],
    max_masternodes: u64,
    penalties: &[Address],
) -> Result<Vec<Address>, HeaderError> {
    let mut set: BTreeSet<Address> = select_candidates(candidates, max_masternodes)?
        .into_iter()
        .collect();
    for p in penalties {
        set.remove(p);
    }
    if set.is_empty() {
        return Err(HeaderError::EmptyCheckpointList);
    }
    Ok(set.into_iter().collect())
}

/// Everything removed from the snapshot's signers at checkpoint `number`: `current`, the penalties
/// of this epoch, then the `Penalties` of checkpoints `number - i * epoch`, `i = 1..=4` while
/// `number > i * epoch` (`xdpos.go:1468-1472`). `previous` maps a checkpoint number to its
/// penalties. geth skips a checkpoint it cannot find (`removePenaltiesFromBlock`, `xdpos.go:2622-2624`);
/// here it is [`HeaderError::MissingPenaltyHeader`].
pub fn checkpoint_penalties(
    number: u64,
    epoch: u64,
    current: &[Address],
    previous: &BTreeMap<u64, Vec<Address>>,
) -> Result<Vec<Address>, HeaderError> {
    let mut out = current.to_vec();
    for i in 1..=LIMIT_PENALTY_EPOCH {
        let back = epoch.saturating_mul(i);
        if number > back {
            let key = number - back;
            out.extend_from_slice(
                previous
                    .get(&key)
                    .ok_or(HeaderError::MissingPenaltyHeader(key))?,
            );
        }
    }
    Ok(out)
}

/// The list a V1 checkpoint must carry: the snapshot's `signers` minus [`checkpoint_penalties`]
/// (geth `checkSignersOnCheckpoint`, `consensus/XDPoS/xdpos.go:1014-1062`; canonical
/// `engine_v1/engine.go:300-345`). A penalised masternode stays in the snapshot but leaves the
/// header: mainnet checkpoint 469,800 lists 17 of the 18 signers and carries the 18th in `Penalties`.
/// Unlike [`checkpoint_masternodes`] an empty result is not an error here: it is compared with
/// the header, as geth's `compareSignersLists` does.
pub fn checkpoint_signers(
    signers: &[Address],
    number: u64,
    epoch: u64,
    current: &[Address],
    previous: &BTreeMap<u64, Vec<Address>>,
) -> Result<Vec<Address>, HeaderError> {
    let removed = checkpoint_penalties(number, epoch, current, previous)?;
    Ok(signers
        .iter()
        .filter(|s| !removed.contains(s))
        .copied()
        .collect())
}

/// A checkpoint header's list against the one derived by [`checkpoint_masternodes`]. A different
/// set (dropped or extra address) is geth's `errInvalidCheckpointSigners`. The same set in another
/// order is [`HeaderError::CheckpointOrder`]: geth compares as a multiset (`xdpos.go:1125`), so the
/// order is the rule of the producer, which `HeaderVerifier` does not enforce.
pub fn verify_checkpoint_list(listed: &[Address], expected: &[Address]) -> Result<(), HeaderError> {
    if !same_set(listed, expected) {
        return Err(HeaderError::InvalidCheckpointSigners);
    }
    if listed != expected {
        return Err(HeaderError::CheckpointOrder);
    }
    Ok(())
}

/// geth `checkSignersOnCheckpoint` (`xdpos.go:1069-1076`): `Penalties` of the header equals the
/// computed list byte for byte.
pub fn verify_checkpoint_penalties(
    header_penalties: &[u8],
    computed: &[Address],
) -> Result<(), HeaderError> {
    let bytes: Vec<u8> = computed.iter().flat_map(|a| a.0).collect();
    if header_penalties != bytes {
        return Err(HeaderError::InvalidCheckpointPenalties);
    }
    Ok(())
}

/// The part of geth's `Penalties` compare that is computable without the comeback list: every address
/// of `computed` (the creator penalties, [`crate::v1::penalty::creator_penalties`]) must be in the
/// header's list. geth compares the whole list byte for byte (`xdpos.go:1069-1076`); the rest of
/// its list is the comebacks (`hooks.go:242-297`), which need block bodies and are not computed here,
/// so a header that carries more than `computed` is not refused.
pub fn verify_penalties_cover(
    header_penalties: &[u8],
    computed: &[Address],
) -> Result<(), HeaderError> {
    let listed = addresses(header_penalties);
    if computed.iter().all(|a| listed.contains(a)) {
        return Ok(());
    }
    Err(HeaderError::InvalidCheckpointPenalties)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// mainnet epoch 5556 gap stays at 18; epoch 5557 gap (5,000,850) uses 108.
    #[test]
    fn mainnet_raises_the_cap_at_tip_increase() {
        let tip = Some(5_000_000);
        let max_v2 = 108;
        assert_eq!(
            max_masternodes(4_999_950, tip, None, max_v2),
            MAX_MASTERNODES
        );
        assert_eq!(max_masternodes(5_000_000, tip, None, max_v2), 108);
        assert_eq!(max_masternodes(5_000_850, tip, None, max_v2), 108);
    }
}
