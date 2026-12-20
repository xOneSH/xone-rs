//! Epoch switches of V2: detection by round, and the lists a switch header must carry.

use std::collections::BTreeMap;

use alloy_primitives::{Address, Bytes, B256};
use xone_chainspec::{ChainSpec, V2};
use xone_primitives::{ExtraFieldsV2, Header};

use super::{
    gap_snapshot::SnapshotV2,
    masternodes::{first_v2_block, max_masternodes},
    readiness, Error,
};
use crate::chain::{BlockReader, PenaltyHistory};
use crate::penalty;

/// geth `IsEpochSwitch` (`engine_v2/engine.go:1952-2013`): `(is switch, epoch number)`. The V2 switch
/// block is a switch, a V1 block is not, the first V2 block (its QC is for the switch block) is one,
/// and any other block is one when the round of its QC is before the start round of its own epoch.
/// Epochs are counted in rounds, so a block number says nothing here.
pub fn is_epoch_switch(
    v2: &V2,
    epoch: u64,
    number: u64,
    fields: Option<&ExtraFieldsV2>,
) -> Result<(bool, u64), Error> {
    let epoch_of = |round: u64| round.checked_div(epoch).ok_or(Error::ZeroEpoch);
    if number == v2.switch_block {
        return Ok((true, epoch_of(number)?));
    }
    if number < v2.switch_block {
        return Ok((false, 0));
    }
    let fields = fields.ok_or(Error::Missing {
        what: "V2 extra fields",
        number,
    })?;
    let round = fields.round;
    let num = v2.switch_epoch.wrapping_add(epoch_of(round)?);
    let qc = &fields.quorum_cert.proposed_block_info;
    if qc.number == v2.switch_block {
        return Ok((true, num));
    }
    let start = round - round.checked_rem(epoch).ok_or(Error::ZeroEpoch)?;
    Ok((qc.round < start, num))
}

/// [`is_epoch_switch`] of a header.
pub fn of_header(v2: &V2, epoch: u64, h: &Header) -> Result<(bool, u64), Error> {
    if h.number <= v2.switch_block {
        return is_epoch_switch(v2, epoch, h.number, None);
    }
    let fields = h.extra_fields_v2().map_err(|_| Error::Missing {
        what: "V2 extra fields",
        number: h.number,
    })?;
    is_epoch_switch(v2, epoch, h.number, Some(&fields))
}

/// Official subnet `IsEpochSwitch` (`block % epoch == 0`) when `spec.xdpos.subnet`,
/// otherwise [`of_header`].
pub fn of_header_spec(spec: &ChainSpec, h: &Header) -> Result<(bool, u64), Error> {
    if spec.xdpos.subnet {
        let epoch = spec.xdpos.epoch;
        if epoch == 0 {
            return Err(Error::ZeroEpoch);
        }
        return Ok((h.number.is_multiple_of(epoch), h.number / epoch));
    }
    let v2 = spec.xdpos.v2.as_ref().ok_or(Error::NoV2)?;
    of_header(v2, spec.xdpos.epoch, h)
}

/// geth `isEpochSwitchAtRound` (`engine_v2/timeout.go:505-526`): whether a block of `round` on this
/// parent opens an epoch. Used by the producer to pick the list before the block exists.
pub fn is_epoch_switch_at_round(
    v2: &V2,
    epoch: u64,
    round: u64,
    parent_number: u64,
    parent_round: u64,
) -> Result<(bool, u64), Error> {
    let num = v2
        .switch_epoch
        .wrapping_add(round.checked_div(epoch).ok_or(Error::ZeroEpoch)?);
    if parent_number == v2.switch_block {
        return Ok((true, num));
    }
    if round <= parent_round {
        return Ok((false, num));
    }
    let start = round - round.checked_rem(epoch).ok_or(Error::ZeroEpoch)?;
    Ok((parent_round < start, num))
}

/// What the switch block being verified needs to know.
#[derive(Debug, Clone)]
pub struct SwitchQuery {
    pub number: u64,
    pub parent: B256,
    /// Round of the block itself: it selects `maxMasternodes`.
    pub round: u64,
    /// Round of its parent: it selects the config of the penalty rules.
    pub parent_round: u64,
    /// Masternodes of the epoch that ends.
    pub parent_masternodes: Vec<Address>,
}

/// The `Validators` (in order) and `Penalties` of a switch header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    pub validators: Vec<Address>,
    pub penalties: Vec<Address>,
}

/// geth `calcMasternodes` (`engine.go:2023-2096`) with the penalties from `penalties`, which gets the
/// pool. The block after the V2 switch block has no penalties and its pool is only cut; a switch with
/// an empty pool is an error, and one whose pool is all penalised yields an empty list that the
/// header check then refuses. From the PQ readiness gate ([`readiness`]) the list leaves out the
/// candidates without a vote key in `vote_keys` (the gap block's, `None` on a chain without the
/// gate); the penalties stay those of the whole pool.
pub fn lists(
    spec: &ChainSpec,
    q: &SwitchQuery,
    snapshot: &SnapshotV2,
    vote_keys: Option<&BTreeMap<Address, Bytes>>,
    penalties: impl FnOnce(&[Address]) -> Result<Vec<Address>, Error>,
) -> Result<Expected, Error> {
    let v2 = spec.xdpos.v2.as_ref().ok_or(Error::NoV2)?;
    let max = max_masternodes(v2, q.round)?;
    let pool = &snapshot.candidates;
    if pool.is_empty() {
        return Err(Error::SnapshotEmpty);
    }
    if q.number == v2.switch_block + 1 {
        return Ok(Expected {
            validators: first_v2_block(pool, max),
            penalties: Vec::new(),
        });
    }
    let penalties = penalties(pool)?;
    let validators = if spec.is_after_pq_v05_deadline1(q.number) {
        deadline1_masternodes(spec, q, pool, vote_keys, &penalties, max)?
    } else {
        readiness::masternodes(
            spec,
            q.number,
            pool,
            vote_keys,
            q.parent_masternodes.len(),
            &penalties,
            max,
        )?
    };
    Ok(Expected {
        validators,
        penalties,
    })
}

/// v0.5 Deadline 1 (whitepaper section 6.5): an epoch switch after `deadline1Block` excludes
/// candidates without a valid PQ vote key from the pool before the `maxMasternodes` cut, so keyed
/// standby candidates fill the vacated seats. `deadline1Block == 0` disables it, as
/// does a switch at the deadline itself. The penalties are not changed. When the filter would empty
/// the derived set, the unfiltered derived set is kept. Without the loaded vote keys of the gap
/// block the switch is an error rather than a guess.
fn deadline1_masternodes(
    spec: &ChainSpec,
    q: &SwitchQuery,
    pool: &[Address],
    vote_keys: Option<&BTreeMap<Address, Bytes>>,
    penalties: &[Address],
    max: usize,
) -> Result<Vec<Address>, Error> {
    let gap = super::gap_snapshot::gap_number(q.number, spec.xdpos.epoch, spec.xdpos.gap)?;
    let keys = vote_keys.ok_or(Error::Missing {
        what: "PQ vote keys of the gap block",
        number: gap,
    })?;
    let id = xone_evm::fees::hybrid_pq_id(spec).unwrap_or(xone_evm::fees::NO_PQ_ID);
    let kept: Vec<Address> = pool
        .iter()
        .copied()
        .filter(|a| readiness::registered_for(id, keys, a))
        .collect();
    if !kept.is_empty() {
        let filtered = readiness::masternodes(
            spec,
            q.number,
            &kept,
            vote_keys,
            q.parent_masternodes.len(),
            penalties,
            max,
        )?;
        if !filtered.is_empty() {
            return Ok(filtered);
        }
    }
    readiness::masternodes(
        spec,
        q.number,
        pool,
        vote_keys,
        q.parent_masternodes.len(),
        penalties,
        max,
    )
}

/// [`lists`] with the penalties of the V2 penalty engine over the chain reader.
pub fn expected<R: BlockReader + PenaltyHistory>(
    spec: &ChainSpec,
    reader: &R,
    q: &SwitchQuery,
    snapshot: &SnapshotV2,
    vote_keys: Option<&BTreeMap<Address, Bytes>>,
) -> Result<Expected, Error> {
    lists(spec, q, snapshot, vote_keys, |pool| {
        Ok(penalty::v2::penalties(
            spec,
            reader,
            &penalty::v2::Input {
                number: q.number,
                parent: q.parent,
                round: q.parent_round,
                parent_masternodes: &q.parent_masternodes,
                candidates: pool,
            },
        )?)
    })
}

/// Bounded proofs (`ci/kani.sh xone-consensus`): `epoch` in 1..=8, `round` and `pr` below 64 (a full `u64` range timed out at 10 min), an empty config map.
#[cfg(kani)]
mod proofs {
    use super::*;
    use std::collections::BTreeMap;

    fn v2(switch_block: u64, switch_epoch: u64) -> V2 {
        V2 {
            switch_block,
            switch_epoch,
            configs: BTreeMap::new(),
            bal_seal_block: None,
        }
    }

    /// A block of `round` opens an epoch only when its parent is the switch block, or when its round
    /// is above the parent round and the parent round is before the start round of its own epoch.
    /// The function never fails for `epoch >= 1` (no underflow in `round - round % epoch`).
    #[kani::proof]
    fn at_round_switch_needs_parent_before_epoch_start() {
        let sb: u64 = kani::any();
        let se: u64 = kani::any();
        let epoch: u64 = kani::any_where(|e: &u64| (1..=8).contains(e));
        let round: u64 = kani::any_where(|r: &u64| *r < 64);
        let pn: u64 = kani::any();
        let pr: u64 = kani::any_where(|r: &u64| *r < 64);
        let Ok((is, num)) = is_epoch_switch_at_round(&v2(sb, se), epoch, round, pn, pr) else {
            panic!("epoch >= 1 never fails");
        };
        assert!(num == se.wrapping_add(round / epoch));
        if is && pn != sb {
            assert!(round > pr);
            assert!(pr < round - round % epoch);
        }
        if pn == sb {
            assert!(is);
        }
    }

    /// Epoch 0 is an error, never a panic.
    #[kani::proof]
    fn at_round_zero_epoch_is_an_error() {
        let r = is_epoch_switch_at_round(
            &v2(kani::any(), kani::any()),
            0,
            kani::any(),
            kani::any(),
            kani::any(),
        );
        assert!(matches!(r, Err(Error::ZeroEpoch)));
    }

    /// Without V2 fields: the switch block is a switch, any lower block is not, and neither fails.
    #[kani::proof]
    fn switch_block_is_switch_and_v1_is_not() {
        let sb: u64 = kani::any();
        let se: u64 = kani::any();
        let epoch: u64 = kani::any_where(|e: &u64| *e >= 1);
        let number: u64 = kani::any_where(|n: &u64| *n <= sb);
        let Ok((is, num)) = is_epoch_switch(&v2(sb, se), epoch, number, None) else {
            panic!("a block at or below the switch block never needs fields");
        };
        assert!(is == (number == sb));
        if number < sb {
            assert!(num == 0);
        }
    }

    fn fields(round: u64, qc_round: u64, qc_number: u64) -> ExtraFieldsV2 {
        ExtraFieldsV2 {
            round,
            quorum_cert: xone_primitives::QuorumCert {
                proposed_block_info: xone_primitives::BlockInfo {
                    hash: B256::ZERO,
                    round: qc_round,
                    number: qc_number,
                },
                signatures: Vec::new(),
                gap_number: 0,
            },
        }
    }

    /// Row 54 of `docs/assurance/invariants.tsv`. A V2 block above the switch block, whose QC is not
    /// for the switch block, opens an epoch exactly when its QC round lies in an earlier epoch than
    /// its own round: `qc.round < round - round % epoch` is `qc.round / epoch < round / epoch`. The
    /// check never fails (the subtraction cannot underflow). Rounds and QC rounds up to `below`, at
    /// one fixed epoch length per harness (a symbolic divisor did not finish in 20 min).
    fn switch_is_qc_in_an_earlier_epoch(epoch: u64, below: u64) {
        let sb: u64 = kani::any();
        let se: u64 = kani::any();
        let number: u64 = kani::any_where(|n: &u64| *n > sb);
        let round: u64 = kani::any_where(|r: &u64| *r <= below);
        let qr: u64 = kani::any_where(|r: &u64| *r <= below);
        let qn: u64 = kani::any_where(|n: &u64| *n != sb);
        let f = fields(round, qr, qn);
        let Ok((is, num)) = is_epoch_switch(&v2(sb, se), epoch, number, Some(&f)) else {
            panic!("epoch >= 1 with fields never fails");
        };
        assert!(num == se.wrapping_add(round / epoch));
        assert!(is == (qr / epoch < round / epoch));
    }

    /// Epoch 900: XDC mainnet and Apothem; rounds and QC rounds below 2^32 (4.7 million epochs). Every u64
    /// round did not finish in 20 min (64-bit division by 900).
    #[kani::proof]
    fn switch_is_qc_in_an_earlier_epoch_900() {
        switch_is_qc_in_an_earlier_epoch(900, u64::from(u32::MAX));
    }

    /// Epoch 1 and 2: the edge lengths.
    #[kani::proof]
    fn switch_is_qc_in_an_earlier_epoch_1_and_2() {
        switch_is_qc_in_an_earlier_epoch(1, u64::MAX);
        switch_is_qc_in_an_earlier_epoch(2, u64::MAX);
    }

    /// Row 55 of `docs/assurance/invariants.tsv`. A V2 block whose QC is for the switch block always opens an epoch.
    #[kani::proof]
    fn qc_for_the_switch_block_opens_an_epoch() {
        let sb: u64 = kani::any();
        let epoch: u64 = kani::any_where(|e: &u64| *e >= 1);
        let number: u64 = kani::any_where(|n: &u64| *n > sb);
        let f = fields(kani::any(), kani::any(), sb);
        let r = is_epoch_switch(&v2(sb, kani::any()), epoch, number, Some(&f));
        assert!(matches!(r, Ok((true, _))));
    }
}
