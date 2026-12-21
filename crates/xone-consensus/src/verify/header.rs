//! Header verification as geth-XDC runs it on every accepting node, in geth's
//! order, with the strict (full verification) branch everywhere geth has a
//! bulk-sync tolerance. Pure: the caller supplies the parent, the clock and the
//! masternode data of the context; nothing is read from the environment.

#[cfg(feature = "pq-devnet")]
use std::collections::BTreeMap;

#[cfg(feature = "pq-devnet")]
use alloy_primitives::Bytes;
use alloy_primitives::{keccak256, Address, U256};
use xone_chainspec::{ChainSpec, V2};
#[cfg(any(feature = "pq-devnet", feature = "pq-profiles-lab"))]
use xone_primitives::SealError;
use xone_primitives::{signer_cache, Header, QuorumCert, EXTRA_SEAL};

use super::error::HeaderError;
use crate::penalty::same_set;
use crate::v1::{checkpoint::addresses, double_validation, switch, turn};
use crate::v2::{
    self, cert,
    epoch_switch::{self, Expected, SwitchQuery},
    subnet_snapshot,
};

const EXTRA_VANITY: usize = 32;
/// geth `params.XDCBaseFee`, 12.5 gwei (`params/protocol_params.go:175`).
const XDC_BASE_FEE: u64 = 12_500_000_000;
/// geth `gas2500xMultiplier` (`params/xdc_gas.go:32`).
const GAS_2500X_MULTIPLIER: u64 = 50;
/// geth `params.MinGasLimit` and `GasLimitBoundDivisor` (`params/protocol_params.go:26-27`).
pub(super) const MIN_GAS_LIMIT: u64 = 5000;
const GAS_LIMIT_BOUND_DIVISOR: u64 = 1024;
/// Chain id of Apothem, where geth turns the V1 full verification off
/// (`consensus/XDPoS/xdpos.go:1210`, `:1371`).
const APOTHEM_CHAIN_ID: u64 = 51;

/// What the caller knows about a V1 block besides its parent.
#[derive(Debug, Clone, Default)]
pub struct V1Context {
    /// Masternodes of the block's epoch, in checkpoint order (geth `GetMasternodes(header)`).
    pub masternodes: Vec<Address>,
    /// Masternodes of the parent's epoch (geth `GetMasternodes(parent)`), the list of `YourTurn`.
    pub parent_masternodes: Vec<Address>,
    /// Signers of the snapshot at the parent (geth `snap.Signers`).
    pub signers: Vec<Address>,
    /// The checkpoint header of the block's epoch, for the M2 assignment. Unused when the
    /// block is the checkpoint (geth then reads the header itself).
    pub checkpoint: Option<Header>,
    /// The signer list a checkpoint block must carry (geth `checkSignersOnCheckpoint`).
    pub checkpoint_signers: Vec<Address>,
}

/// What the caller knows about a V2 block besides its parent.
#[derive(Debug, Clone, Default)]
pub struct V2Context {
    /// Masternodes of the block's epoch in epoch-switch order. At an epoch switch this is the
    /// list the `Validators` field must equal.
    pub masternodes: Vec<Address>,
    /// Penalties of the block's epoch. On a subnet header these are the
    /// gap-plus-one snapshot penalties (empty on other subnet blocks).
    pub penalties: Vec<Address>,
    /// Official subnet `NextValidators` expected at a gap-plus-one block.
    /// Empty on mainnet and on other subnet blocks.
    pub next_validators: Vec<Address>,
    /// Masternodes of the parent's epoch, which sign the quorum certificate. `None` when the
    /// parent is the V1 switch block: the list is then in the parent's `extra_data`.
    pub parent_masternodes: Option<Vec<Address>>,
    /// Number of the epoch-switch block of the parent's epoch.
    pub parent_epoch_switch: u64,
    /// Devnet only: the registered ML-DSA-65 keys that select the hybrid QC and seal check.
    /// Without the `pq-devnet` feature it has no fields, so every caller writes
    /// `pq_keys: Default::default()` whatever features the build unifies.
    pub pq_keys: PqKeys,
}

/// Devnet only: the key maps of the hybrid scheme for one header, each from
/// `v2::hybrid::registry_keys` at the gap post-state of its epoch. No fields without the
/// `pq-devnet` feature. `None` keeps today's classical check before `pqConsensusBlock`.
/// A hybrid epoch with no loaded set is refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PqKeys {
    /// Vote keys of the parent's epoch, the epoch of the QC signers (role `Vote`). On a chain spec
    /// with `pq_devnet`, `Some` verifies the QC with the hybrid scheme.
    #[cfg(feature = "pq-devnet")]
    pub vote_keys: Option<BTreeMap<Address, Bytes>>,
    /// Seal keys of the header's epoch (role `Seal`). On a chain spec with `pq_devnet`, `Some`
    /// recovers the proposer with the hybrid seal (`SealV2`).
    #[cfg(feature = "pq-devnet")]
    pub seal_keys: Option<BTreeMap<Address, Bytes>>,
}

/// Devnet only: the key map that selects the hybrid scheme, if the chain spec sets
/// `pq_devnet` and the caller gave one. No map on a hybrid epoch is a refusal; every
/// earlier epoch keeps the classical check.
#[cfg(feature = "pq-devnet")]
fn hybrid_keys<'k>(
    spec: &ChainSpec,
    keys: &'k Option<BTreeMap<Address, Bytes>>,
) -> Option<&'k BTreeMap<Address, Bytes>> {
    keys.as_ref().filter(|_| spec.pq_devnet())
}

#[derive(Debug, Clone)]
pub enum Context {
    V1(Box<V1Context>),
    V2(V2Context),
}

pub struct HeaderVerifier<'a> {
    spec: &'a ChainSpec,
}

fn nonce_ok(h: &Header) -> bool {
    h.nonce.0 == [0u8; 8] || h.nonce.0 == [0xffu8; 8]
}

/// geth `VerifyGaslimit` (`consensus/misc/gaslimit.go:26`).
pub(super) fn verify_gas_limit(parent: u64, have: u64) -> Result<(), HeaderError> {
    // geth: `int64(parent) - int64(header)`, negated when below zero.
    let diff = parent
        .cast_signed()
        .wrapping_sub(have.cast_signed())
        .unsigned_abs();
    if diff >= parent / GAS_LIMIT_BOUND_DIVISOR {
        return Err(HeaderError::InvalidGasLimit { have, parent });
    }
    if have < MIN_GAS_LIMIT {
        return Err(HeaderError::GasLimitTooLow(have));
    }
    Ok(())
}

/// Computes the `Validators` and `Penalties` an epoch-switch block must carry, from the gap snapshot
/// and the penalty engine (see [`epoch_switch::expected`]).
pub type Derive<'a> = &'a dyn Fn(&SwitchQuery) -> Result<Expected, v2::Error>;

impl<'a> HeaderVerifier<'a> {
    pub fn new(spec: &'a ChainSpec) -> Self {
        Self { spec }
    }

    fn v2(&self) -> Option<&V2> {
        self.spec.xdpos.v2.as_ref()
    }

    /// True if the XDPoS V2 rules apply to `number` (geth `IsV2Block`: above the switch block).
    pub fn is_v2(&self, number: u64) -> bool {
        self.spec.xdpos.is_v2(number)
    }

    /// Verify `header` against its `parent`. `now` is the caller's clock in seconds.
    pub fn verify(
        &self,
        header: &Header,
        parent: &Header,
        now: u64,
        ctx: &Context,
    ) -> Result<(), HeaderError> {
        // an Ethereum block numbered 0 is refused for its number (bcInvalidHeaderTest/wrongNumber)
        if header.number == 0 && header.is_ethereum_layout() && self.spec.ethereum_rules {
            return Err(HeaderError::EthNumber {
                have: 0,
                parent: parent.number,
            });
        }
        if header.number == 0 {
            return Err(HeaderError::Genesis);
        }
        // Hive/Ethereum headers are not XDPoS-sealed: parent link, then the
        // post-Merge or pre-Merge rules.
        if header.is_ethereum_layout() {
            // on an XDC chain a header that decodes in the Ethereum layout (a short `extraData` and
            // empty validators, validator and penalties) would skip the seal, turn and QC checks. Every real
            // XDPoS header carries its seal in `validator`, so such a header is refused.
            if !self.spec.ethereum_rules {
                return Err(HeaderError::EthereumLayout(header.number));
            }
            self.parent_link(header, parent)?;
            let post_merge = self.spec.is_post_merge(header.number, header.difficulty)
                || self.spec.is_shanghai_at(header.number, header.timestamp);
            if post_merge {
                super::eth_header::validate_header(self.spec, header, parent)?;
            } else {
                super::eth_header::validate_pre_merge(self.spec, header, parent)?;
            }
            return Ok(());
        }
        self.unsealed_fields(header)?;
        match (self.is_v2(header.number), ctx) {
            (false, Context::V1(c)) => self.verify_v1(header, parent, now, c),
            (true, Context::V2(c)) => self.verify_v2(header, parent, now, c, None),
            _ => Err(HeaderError::WrongContext(header.number)),
        }
    }

    /// [`Self::verify`] for a V2 block, with the `Validators` and `Penalties` of an epoch-switch block
    /// computed by `derive` instead of read from `ctx`. An error from `derive` rejects the block.
    pub fn verify_derived(
        &self,
        header: &Header,
        parent: &Header,
        now: u64,
        ctx: &V2Context,
        derive: Derive<'_>,
    ) -> Result<(), HeaderError> {
        if header.number == 0 {
            return Err(HeaderError::Genesis);
        }
        self.unsealed_fields(header)?;
        if !self.is_v2(header.number) {
            return Err(HeaderError::WrongContext(header.number));
        }
        self.verify_v2(header, parent, now, ctx, Some(derive))
    }

    /// geth `verifyNoUnsealedFields` (`consensus/XDPoS/xdpos.go:766`). XDC has one optional header
    /// field, `BaseFee`: at geth-XDC tag v3.0.0-testnet-2 `core/types/block.go` declares no
    /// withdrawals root, blob gas, beacon root, requests hash, access list hash or slot number, at
    /// any fork (Amsterdam included).
    fn unsealed_fields(&self, h: &Header) -> Result<(), HeaderError> {
        let ok = h.withdrawals_hash.is_none()
            && h.blob_gas_used.is_none()
            && h.excess_blob_gas.is_none()
            && h.parent_beacon_root.is_none()
            && h.requests_hash.is_none()
            && h.block_access_list_hash.is_none()
            && h.slot_number.is_none();
        ok.then_some(()).ok_or(HeaderError::UnsealedFields)
    }

    fn parent_link(&self, h: &Header, parent: &Header) -> Result<(), HeaderError> {
        if parent.number != h.number - 1 || parent.hash() != h.parent_hash {
            return Err(HeaderError::UnknownAncestor(h.number - 1));
        }
        Ok(())
    }

    // ---------------------------------------------------------------- V1

    /// geth `XDPoS.verifyHeader` V1 branch, `verifyCascadingFields`, `verifySeal`
    /// (`consensus/XDPoS/xdpos.go:808-1375`).
    fn verify_v1(
        &self,
        h: &Header,
        parent: &Header,
        now: u64,
        ctx: &V1Context,
    ) -> Result<(), HeaderError> {
        let x = &self.spec.xdpos;
        let (n, epoch) = (h.number, x.epoch);
        if h.timestamp > now {
            return Err(HeaderError::FutureBlock {
                time: h.timestamp,
                now,
            });
        }
        let checkpoint = n.checked_rem(epoch).ok_or(HeaderError::ZeroEpoch)? == 0;
        if checkpoint && !h.coinbase.is_zero() {
            return Err(HeaderError::CheckpointBeneficiary);
        }
        if !nonce_ok(h) {
            return Err(HeaderError::InvalidVote);
        }
        if checkpoint && h.nonce.0 != [0u8; 8] {
            return Err(HeaderError::InvalidCheckpointVote);
        }
        let len = h.extra_data.len();
        if len < EXTRA_VANITY {
            return Err(HeaderError::MissingVanity);
        }
        if len < EXTRA_VANITY + EXTRA_SEAL {
            return Err(HeaderError::MissingSignature);
        }
        let signer_bytes = len - EXTRA_VANITY - EXTRA_SEAL;
        let at_or_past_switch = self.v2().is_some_and(|v2| n >= v2.switch_block);
        if !checkpoint && signer_bytes != 0 && !at_or_past_switch {
            return Err(HeaderError::ExtraSigners);
        }
        if checkpoint && !signer_bytes.is_multiple_of(Address::len_bytes()) {
            return Err(HeaderError::InvalidCheckpointSigners);
        }
        if !h.mix_digest.is_zero() {
            return Err(HeaderError::InvalidMixDigest);
        }
        if h.uncle_hash != keccak256([alloy_rlp::EMPTY_LIST_CODE]) {
            return Err(HeaderError::InvalidUncleHash);
        }
        // Cascading fields.
        self.parent_link(h, parent)?;
        crate::v1::check_timestamp(parent.timestamp, h.timestamp, x.period)?;
        let full_verify = self.spec.chain_id != APOTHEM_CHAIN_ID;
        // geth skips the whole signer-set check for a pinned set of checkpoints whose historical
        // masternode list a strict re-election cannot reproduce (`checkSignersOnCheckpoint`
        // returns nil at `engine_v1/engine.go:276` for `IsIgnoreSignerCheckBlock`): mainnet
        // 27,307,800 is one, where 37 candidates tie on cap across the 108 cut.
        if checkpoint
            && full_verify
            && !crate::v1::checkpoint::is_ignore_signer_check_block(self.spec.chain_id, n)
        {
            let listed = addresses(&h.extra_data[EXTRA_VANITY..len - EXTRA_SEAL]);
            if !same_set(&listed, &ctx.checkpoint_signers) {
                return Err(HeaderError::InvalidCheckpointSigners);
            }
        }
        self.verify_seal_v1(h, parent, full_verify, ctx)
    }

    fn verify_seal_v1(
        &self,
        h: &Header,
        parent: &Header,
        double_validation: bool,
        ctx: &V1Context,
    ) -> Result<(), HeaderError> {
        let (n, epoch) = (h.number, self.spec.xdpos.epoch);
        let creator = h.v1_signer()?;

        // The parent's creator is geth `whoIsCreator(parent)`, which is also the
        // newest entry of the snapshot's recent signers.
        let parent_creator = (parent.number != 0)
            .then(|| parent.v1_signer())
            .transpose()?;
        let want = turn::difficulty(
            &ctx.parent_masternodes,
            parent.number,
            parent_creator,
            creator,
        )?;
        turn::check_difficulty(h.difficulty.as_limbs()[0].cast_signed(), want)?;
        turn::authorize(
            creator,
            &ctx.signers,
            &ctx.masternodes,
            parent_creator,
            n,
            epoch,
        )?;

        if double_validation && n > epoch {
            double_validation::check_double_validation(h, creator, || {
                double_validation::assigned_validator(
                    h,
                    creator,
                    ctx.checkpoint.as_ref(),
                    epoch,
                    self.spec.effective.tip_randomize.is_active(n),
                )
            })?;
        }
        Ok(())
    }

    // ---------------------------------------------------------------- V2

    /// geth `engine_v2.verifyHeader` under full verification
    /// (`consensus/XDPoS/engines/engine_v2/verifyHeader.go:68`).
    fn verify_v2(
        &self,
        h: &Header,
        parent: &Header,
        now: u64,
        ctx: &V2Context,
        derive: Option<Derive<'_>>,
    ) -> Result<(), HeaderError> {
        let v2 = self.v2().ok_or(HeaderError::NoV2Section)?;
        let epoch = self.spec.xdpos.epoch;
        match h.validator.len() {
            0 => return Err(HeaderError::NoValidatorSignatureV2),
            // lab only: on a chain with a signature profile row only the exact item length is a seal
            // (a 65-byte classical seal is refused); a chain without a row never reaches this arm
            #[cfg(feature = "pq-profiles-lab")]
            n if self.spec.pq_profile().is_some() => {
                if !self
                    .spec
                    .pq_profile()
                    .is_some_and(|p| n == v2::profile::item_len(p))
                {
                    return Err(HeaderError::ValidatorSignatureLength(n));
                }
            }
            65 => {}
            // devnet only: a hybrid seal, 65 + 3,309 bytes (65 + 4,627 for the `ecdsa+mldsa87`
            // policy pair), where the seal keys select it (including Stage 4, where seals keep the
            // single canonical hybrid encoding so relayers cannot create hash twins)
            #[cfg(feature = "pq-devnet")]
            n if Some(n) == v2::hybrid::hybrid_sig(self.spec)
                && hybrid_keys(self.spec, &ctx.pq_keys.seal_keys).is_some() => {}
            n => return Err(HeaderError::ValidatorSignatureLength(n)),
        }
        if h.timestamp > now {
            return Err(HeaderError::FutureBlock {
                time: h.timestamp,
                now,
            });
        }
        self.parent_link(h, parent)?;
        verify_gas_limit(parent.gas_limit, h.gas_limit)?;
        if h.gas_used > h.gas_limit {
            return Err(HeaderError::GasUsedExceedsLimit {
                used: h.gas_used,
                limit: h.gas_limit,
            });
        }
        let extra = h.extra_fields_v2()?;
        let (round, qc) = (extra.round, &extra.quorum_cert);
        let mine_period = v2
            .config_at_round(round)
            .ok_or(HeaderError::NoV2Config(round))?
            .mine_period;
        // geth master gates the spacing on `parent.Number >= SwitchBlock`
        // (`consensus/XDPoS/engines/engine_v2/verifyHeader.go:86`), so the first V2 block, whose
        // parent is the switch block, is held to the mine period too. geth's `dev` branch still uses
        // a strict `>` there; the archive's first V2 blocks sit exactly on the boundary either way.
        if parent.number >= v2.switch_block
            && parent.timestamp.wrapping_add(mine_period) > h.timestamp
        {
            return Err(HeaderError::InvalidTimestamp {
                time: h.timestamp,
                parent: parent.timestamp,
                period: mine_period,
            });
        }
        let qc_round = qc.proposed_block_info.round;
        if round <= qc_round {
            return Err(HeaderError::RoundInvalid { round, qc_round });
        }
        self.verify_qc(qc, parent, ctx, v2)?;

        if !nonce_ok(h) {
            return Err(HeaderError::InvalidVote);
        }
        if !h.mix_digest.is_zero() {
            return Err(HeaderError::InvalidMixDigest);
        }
        if h.uncle_hash != keccak256([alloy_rlp::EMPTY_LIST_CODE]) {
            return Err(HeaderError::InvalidUncleHash);
        }
        if self.spec.is_eip1559(h.number) {
            let want = U256::from(XDC_BASE_FEE)
                * U256::from(if self.spec.gas2500x.is_active(h.number) {
                    GAS_2500X_MULTIPLIER
                } else {
                    1
                });
            match h.base_fee {
                None => return Err(HeaderError::MissingBaseFee),
                Some(have) if have != want => {
                    return Err(HeaderError::InvalidBaseFee {
                        have: have.to_string(),
                        want: want.to_string(),
                    })
                }
                Some(_) => {}
            }
        }
        if h.difficulty != U256::from(1) {
            return Err(HeaderError::InvalidDifficulty {
                have: h.difficulty.as_limbs()[0].cast_signed(),
                want: 1,
            });
        }

        if self.spec.xdpos.subnet {
            return self.verify_v2_subnet(h, parent, ctx, v2, round, derive);
        }

        let epoch_switch = epoch_switch::is_epoch_switch(v2, epoch, h.number, Some(&extra))
            .map_err(HeaderError::SwitchDerivation)?
            .0;
        let (mut masternodes, mut penalties) = (ctx.masternodes.clone(), ctx.penalties.clone());
        if epoch_switch {
            if h.nonce.0 != [0u8; 8] {
                return Err(HeaderError::InvalidCheckpointVote);
            }
            if h.validators.is_empty() {
                return Err(HeaderError::EmptyEpochSwitchValidators);
            }
            if !h.validators.len().is_multiple_of(Address::len_bytes()) {
                return Err(HeaderError::InvalidCheckpointSigners);
            }
            if let Some(derive) = derive {
                let parent_round = if parent.number == v2.switch_block {
                    0
                } else {
                    parent.extra_fields_v2()?.round
                };
                let want = derive(&SwitchQuery {
                    number: h.number,
                    parent: h.parent_hash,
                    round,
                    parent_round,
                    parent_masternodes: self.parent_list(parent, ctx, v2)?,
                })
                .map_err(HeaderError::SwitchDerivation)?;
                (masternodes, penalties) = (want.validators, want.penalties);
            }
            let listed = addresses(&h.validators);
            if !same_set(&masternodes, &listed) {
                return Err(HeaderError::ValidatorsNotLegit);
            }
            if self.spec.validator_order.is_active(h.number) && masternodes != listed {
                return Err(HeaderError::ValidatorsOrder);
            }
            if !same_set(&penalties, &addresses(&h.penalties)) {
                return Err(HeaderError::PenaltiesNotLegit);
            }
        } else if !h.validators.is_empty() || !h.penalties.is_empty() {
            return Err(HeaderError::InvalidFieldInNonEpochSwitch);
        }

        // verifyMsgSignature over the masternodes of the block's epoch.
        if masternodes.is_empty() {
            return Err(HeaderError::EmptyMasternodes);
        }
        let validator = self.v2_seal_signer(h, ctx)?;
        if !masternodes.contains(&validator) {
            return Err(HeaderError::ValidatorNotWithinMasternodes(validator));
        }
        if validator != h.coinbase {
            return Err(HeaderError::CoinbaseAndValidatorMismatch {
                coinbase: h.coinbase,
                validator,
            });
        }
        let leader = v2::masternodes::leader(round, epoch, &masternodes)
            .map_err(HeaderError::SwitchDerivation)?;
        if leader != validator {
            return Err(HeaderError::NotItsTurn(validator));
        }
        Ok(())
    }

    /// Official XDC-Subnet `verifyHeader` list rules: current validators only at
    /// `number % epoch == 0`; nextValidators and penalties only at the gap-plus-one
    /// block. The seal is recovered over official `sigHash`.
    fn verify_v2_subnet(
        &self,
        h: &Header,
        parent: &Header,
        ctx: &V2Context,
        v2: &V2,
        round: u64,
        derive: Option<Derive<'_>>,
    ) -> Result<(), HeaderError> {
        let epoch = self.spec.xdpos.epoch;
        let gap = self.spec.xdpos.gap;
        let epoch_switch = subnet_snapshot::is_epoch_switch(h.number, epoch);
        let gap_plus = subnet_snapshot::is_gap_plus_one(h.number, epoch, gap);
        let masternodes = ctx.masternodes.clone();

        if epoch_switch {
            if h.nonce.0 != [0u8; 8] {
                return Err(HeaderError::InvalidCheckpointVote);
            }
            if h.validators.is_empty() {
                return Err(HeaderError::EmptyEpochSwitchValidators);
            }
            if !h.validators.len().is_multiple_of(Address::len_bytes()) {
                return Err(HeaderError::InvalidCheckpointSigners);
            }
            let want = if let Some(derive) = derive {
                let parent_round = if parent.number == v2.switch_block {
                    0
                } else {
                    parent.extra_fields_v2()?.round
                };
                derive(&SwitchQuery {
                    number: h.number,
                    parent: h.parent_hash,
                    round,
                    parent_round,
                    parent_masternodes: self.parent_list(parent, ctx, v2)?,
                })
                .map_err(HeaderError::SwitchDerivation)?
                .validators
            } else {
                masternodes.clone()
            };
            let listed = addresses(&h.validators);
            if !same_set(&want, &listed) {
                return Err(HeaderError::ValidatorsNotLegit);
            }
            if self.spec.validator_order.is_active(h.number) && want != listed {
                return Err(HeaderError::ValidatorsOrder);
            }
        } else if !h.validators.is_empty() {
            return Err(HeaderError::InvalidFieldInNonEpochSwitch);
        }

        if gap_plus {
            if !same_set(&ctx.next_validators, &addresses(&h.next_validators)) {
                return Err(HeaderError::NextEpochValidatorsNotLegit);
            }
            if !same_set(&ctx.penalties, &addresses(&h.penalties)) {
                return Err(HeaderError::PenaltiesNotLegit);
            }
        } else if !h.next_validators.is_empty() || !h.penalties.is_empty() {
            return Err(HeaderError::InvalidFieldInNonGapPlusOne);
        }

        if masternodes.is_empty() {
            return Err(HeaderError::EmptyMasternodes);
        }
        let validator = self.v2_seal_signer(h, ctx)?;
        if !masternodes.contains(&validator) {
            return Err(HeaderError::ValidatorNotWithinMasternodes(validator));
        }
        if validator != h.coinbase {
            return Err(HeaderError::CoinbaseAndValidatorMismatch {
                coinbase: h.coinbase,
                validator,
            });
        }
        let leader = v2::masternodes::leader(round, epoch, &masternodes)
            .map_err(HeaderError::SwitchDerivation)?;
        if leader != validator {
            return Err(HeaderError::NotItsTurn(validator));
        }
        Ok(())
    }

    /// The V2 seal signer. Canonical XDPoSChain `verifyMsgSignature` refuses a high-S seal
    /// (`hasLowS`, v2.7.1 `engine_v2/utils.go:234`, v3.0.0-testnet-2 `:252`), so the `(r, N-s, v^1)`
    /// twin of a seal, which recovers the same signer under another block hash, is refused here too.
    /// The geth-XDC pin does not check it (`utils.go:55-81`; `hasLowS` is only in
    /// QC/TC signer recovery, `:201`): this is stricter than the pin, recorded in
    /// `docs/security/upstream-ledger-2026-11-20.md`. Honest seals from `crypto.Sign` are low-S.
    ///
    /// Devnet only: on a chain spec with `pq_devnet` and seal keys in `ctx`, the proposer
    /// is recovered with the hybrid seal (`v2::hybrid::seal_signer`); the low-S rule stays.
    /// A hybrid epoch with no loaded seal keys is refused. It is not recovered classically.
    fn v2_seal_signer(&self, h: &Header, ctx: &V2Context) -> Result<Address, HeaderError> {
        if !cert::low_s(&h.validator) {
            return Err(HeaderError::ValidatorSignatureHighS);
        }
        #[cfg(feature = "pq-devnet")]
        if let Some(keys) = hybrid_keys(self.spec, &ctx.pq_keys.seal_keys) {
            return v2::hybrid::seal_signer_at(
                self.spec,
                keys,
                &self.spec.v2_sig_hash(h),
                &h.validator,
                Some(h.number),
            )
            .map_err(|e| match e {
                v2::Error::SignatureHighS => HeaderError::ValidatorSignatureHighS,
                v2::Error::SignatureUnrecoverable => HeaderError::Seal(SealError::Invalid),
                v2::Error::PqSignature(a) => HeaderError::SealPqSignature(a),
                v2::Error::PqDevnetOff => HeaderError::PqDevnetOff,
                e => HeaderError::SwitchDerivation(e),
            });
        } else {
            let gap = self.seal_gap(h, ctx)?;
            if v2::hybrid::keys_required(self.spec, gap) {
                return Err(HeaderError::SwitchDerivation(v2::hybrid::missing_keys(gap)));
            }
        }
        // lab only: a chain with a signature profile row recovers the proposer by the profile
        #[cfg(feature = "pq-profiles-lab")]
        if let Some(p) = self.spec.pq_profile() {
            let extra = h.extra_fields_v2()?;
            return v2::profile::seal_signer(self.spec, p, h, &extra, ctx.parent_epoch_switch)
                .map_err(|e| match e {
                    v2::Error::SignatureHighS => HeaderError::ValidatorSignatureHighS,
                    v2::Error::SignatureUnrecoverable => HeaderError::Seal(SealError::Invalid),
                    e => HeaderError::SwitchDerivation(e),
                });
        }
        #[cfg(not(feature = "pq-devnet"))]
        let _ = ctx;
        Ok(signer_cache::recover(
            &self.spec.v2_sig_hash(h),
            &h.validator,
        )?)
    }

    /// The gap block of the epoch that seals `h`: the header's own epoch at a switch, else the parent's.
    #[cfg(feature = "pq-devnet")]
    fn seal_gap(&self, h: &Header, ctx: &V2Context) -> Result<u64, HeaderError> {
        let epoch = self.spec.xdpos.epoch;
        let own = if self.spec.xdpos.subnet {
            if subnet_snapshot::is_epoch_switch(h.number, epoch) {
                h.number
            } else {
                ctx.parent_epoch_switch
            }
        } else {
            let v2 = self
                .spec
                .xdpos
                .v2
                .as_ref()
                .ok_or(HeaderError::NoV2Section)?;
            let extra = h.extra_fields_v2()?;
            let (is_switch, _) = epoch_switch::is_epoch_switch(v2, epoch, h.number, Some(&extra))
                .map_err(HeaderError::SwitchDerivation)?;
            if is_switch {
                h.number
            } else {
                ctx.parent_epoch_switch
            }
        };
        v2::gap_snapshot::gap_number(own, epoch, self.spec.xdpos.gap)
            .map_err(HeaderError::SwitchDerivation)
    }

    /// The masternodes of the parent's epoch: those of the V1 switch block's `extraData` when the
    /// parent is that block, else the context's.
    fn parent_list(
        &self,
        parent: &Header,
        ctx: &V2Context,
        v2: &V2,
    ) -> Result<Vec<Address>, HeaderError> {
        if parent.number == v2.switch_block {
            switch::switch_masternodes(parent)
        } else {
            ctx.parent_masternodes
                .clone()
                .ok_or(HeaderError::MissingMasternodes)
        }
    }

    /// geth `verifyQC` (`engine_v2/utils.go:315`). Where geth tolerates a gap number that
    /// disagrees with the epoch switch because a snapshot matches, this rejects.
    ///
    /// The QC must certify the parent: the pin's `verifyHeader` always resolves the parent and
    /// passes it to `VerifyBlockInfo` (`utils.go:470`), which refuses a hash mismatch
    /// (`utils.go:628-633`). Canonical XDPoSChain skips that on a single-header import
    /// (`parents = nil`) and accepts a QC for any known ancestor; this follows the pin, as
    /// canonical's own batch import does.
    fn verify_qc(
        &self,
        qc: &QuorumCert,
        parent: &Header,
        ctx: &V2Context,
        v2: &V2,
    ) -> Result<(), HeaderError> {
        let x = &self.spec.xdpos;
        let info = &qc.proposed_block_info;
        let masternodes = self.parent_list(parent, ctx, v2)?;
        if masternodes.is_empty() || info.hash != parent.hash() {
            return Err(HeaderError::QcEpochInfo);
        }
        let threshold = v2
            .config_at_round(info.round)
            .ok_or(HeaderError::NoV2Config(info.round))?
            .cert_threshold;
        // devnet only: hybrid votes where the chain spec sets `pq_devnet` and the vote keys
        // of the parent's epoch are given. A hybrid epoch with no loaded vote keys is refused.
        // Every earlier epoch keeps today's check.
        #[cfg(feature = "pq-devnet")]
        let checked = match hybrid_keys(self.spec, &ctx.pq_keys.vote_keys) {
            Some(keys) => {
                // the family of the parent's epoch, the epoch of the QC signers, from the chain spec
                let index = xone_primitives::pq_registry::epoch_index(
                    ctx.parent_epoch_switch,
                    self.spec.xdpos.epoch,
                );
                let family = v2::hybrid::Family::of_epoch(self.spec, index);
                v2::hybrid::verify_qc(self.spec, family, keys, qc, &masternodes, threshold)
            }
            None => match v2::gap_snapshot::gap_number(ctx.parent_epoch_switch, x.epoch, x.gap) {
                Ok(gap) if v2::hybrid::keys_required(self.spec, gap) => {
                    Err(v2::hybrid::missing_keys(gap))
                }
                Ok(_) => cert::verify_qc(qc, &masternodes, threshold),
                Err(e) => Err(e),
            },
        };
        #[cfg(all(not(feature = "pq-devnet"), not(feature = "pq-profiles-lab")))]
        let checked = cert::verify_qc(qc, &masternodes, threshold);
        // lab only: on a chain with a signature profile row the QC is checked by the profile; a chain
        // without one keeps today's check
        #[cfg(feature = "pq-profiles-lab")]
        let checked = match self.spec.pq_profile() {
            Some(p) => v2::profile::verify_qc(self.spec, p, qc, &masternodes, threshold),
            None => cert::verify_qc(qc, &masternodes, threshold),
        };
        checked.map_err(|e| match e {
            v2::Error::SignatureUnrecoverable => HeaderError::QcSignatureUnrecoverable,
            v2::Error::SignatureHighS => HeaderError::QcSignatureHighS,
            v2::Error::SignerNotMasternode(a) => HeaderError::QcSignerNotMasternode(a),
            v2::Error::BelowThreshold {
                unique, required, ..
            } => HeaderError::QcBelowThreshold { unique, required },
            #[cfg(feature = "pq-devnet")]
            v2::Error::PqSignature(a) => HeaderError::QcPqSignature(a),
            #[cfg(feature = "pq-devnet")]
            v2::Error::SignatureBytes { bytes, cap } => {
                HeaderError::QcSignatureBytes { bytes, cap }
            }
            #[cfg(feature = "pq-devnet")]
            v2::Error::PqDevnetOff => HeaderError::PqDevnetOff,
            e => HeaderError::SwitchDerivation(e),
        })?;

        let base = parent_epoch_base(ctx.parent_epoch_switch, x.epoch);
        let expected = base.saturating_sub(x.gap);
        if expected != qc.gap_number {
            return Err(HeaderError::QcGapNumber {
                expected,
                got: qc.gap_number,
            });
        }

        // VerifyBlockInfo against the parent.
        if info.number != parent.number {
            return Err(HeaderError::QcBlockNumber {
                want: parent.number,
                got: info.number,
            });
        }
        if info.number == v2.switch_block {
            return match info.round {
                0 => Ok(()),
                r => Err(HeaderError::QcSwitchRound(r)),
            };
        }
        let want = parent.extra_fields_v2()?.round;
        if want != info.round {
            return Err(HeaderError::QcRound {
                want,
                got: info.round,
            });
        }
        Ok(())
    }
}

fn parent_epoch_base(switch: u64, epoch: u64) -> u64 {
    // epoch 0 is refused at load; never divide by it here
    switch - switch.checked_rem(epoch).unwrap_or(0)
}
