//! XDC chain specifications and genesis handling.
//!
//! The fork table is `generated/forks.json`, written by `conformance/exporter`
//! from geth-XDC at the SHA recorded in `conformance/PIN`; nothing in it is typed
//! by hand. The genesis JSON files are byte-exact copies from that pin.

pub mod dao;
mod denylist;
pub mod eip7910;
pub mod ephemery;
mod ethereum;
mod forkid;
mod genesis;
mod historical_balance;
mod nethermind;
mod networks;
mod pq_policy;
mod required;
mod reward_check;

#[cfg(all(feature = "pq-devnet", feature = "pq-profiles-lab"))]
compile_error!("the `pq-devnet` and `pq-profiles-lab` features must not be on together");

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};

pub use denylist::{default_denylist_block, is_denylisted, DENYLIST};
pub use eip7910::{BlobSchedule, Eip7910};
pub use ethereum::{
    apply_time_overrides, merge_block, official_deposit_contract, official_ttd, EthereumNetwork,
    TimeChange, MAINNET_MERGE_BLOCK, OVERRIDE_FORKS,
};
pub use forkid::{ForkId, ForkIdError, ForkSchedule};
pub use genesis::{Genesis, GenesisAccount};
pub use historical_balance::{historical_balance, HISTORICAL_BALANCE_LAST_BLOCK};
pub use nethermind::{is_nethermind_subnet, load_nethermind_subnet};
pub use networks::{
    apothem, devnet, devnet551, load, load_custom, load_named, mainnet, net2040, qnet,
    smc_addresses, v2_total_difficulty, Network, PqEquivocationPenalty, PqEquivocationPolicy,
    PqMigrationStage, APOTHEM_COINBASE_OWNER_PER_TX, FORKS_JSON, QNET_CHAIN_ID, V2_SWITCH_TD,
};
pub use pq_policy::{
    PolicyAccounts, PolicyActivation, PolicyAggregate, PolicyConsensus, PolicyContext, PolicyError,
    PolicyMode, PolicyPair, PqPolicy, NIST_CATEGORIES, PQ_POLICY_DOMAIN, PQ_POLICY_KEY,
    PQ_POLICY_VERSION,
};
pub use required::{
    check_required, merge_required_blocks, parse_required_blocks, RequiredBlockMismatch,
};
pub use reward_check::{reward_schedule_gaps, Gap, GapKind};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("required fork block `{0}` is absent from the chain config")]
    MissingFork(&'static str),
    #[error("network `{0}` has no row in the generated fork table")]
    MissingNetwork(&'static str),
    #[error("the generated fork table sets `{0}`, which this crate does not model")]
    UnmodelledFork(String),
    #[error("required key `{0}` is absent from the genesis config")]
    MissingConfig(&'static str),
    #[error("unknown network `{0}`")]
    UnknownNetwork(String),
    #[error("invalid genesis json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid {field}: {value}")]
    InvalidValue { field: &'static str, value: String },
    #[error("genesis activates `{0}` at block 0, which is not supported yet")]
    Unsupported(&'static str),
}

/// Custom genesis `config` key of [`ChainSpec::wide_balance_fix`] (not a geth-XDC row).
pub const WIDE_BALANCE_FIX_KEY: &str = "wideBalanceFixBlock";
/// Custom genesis `config` key of [`ChainSpec::coinbase_owner_per_tx`] (not a geth-XDC row).
pub const COINBASE_OWNER_PER_TX_KEY: &str = "coinbaseOwnerPerTxBlock";
/// Custom genesis `config` key of [`ChainSpec::eip7997_factory`] (not a geth-XDC row).
pub const EIP7997_FACTORY_KEY: &str = "eip7997FactoryBlock";
/// Whether this crate was built with `pq-devnet`, the feature that lets a genesis schedule the PQ rows.
/// Cargo unifies features per build, so a dependent crate may lack the feature while this one has it.
pub const PQ_DEVNET_BUILD: bool = cfg!(feature = "pq-devnet");
/// Custom genesis `config` key of the legacy PQ devnet switch (not a geth-XDC row): `true` sets
/// [`ChainSpec::pq_block`] and [`ChainSpec::pq_consensus_block`] to block 0, `false` leaves both never.
pub const PQ_DEVNET_KEY: &str = "pqDevnet";
/// Custom genesis `config` key of [`ChainSpec::pq_block`] (not a geth-XDC row).
pub const PQ_BLOCK_KEY: &str = "pqBlock";
/// Custom genesis `config` key of [`ChainSpec::pq_consensus_block`] (not a geth-XDC row).
pub const PQ_CONSENSUS_BLOCK_KEY: &str = "pqConsensusBlock";
/// Custom genesis `config` key of [`ChainSpec::pq_tx_block`] (not a geth-XDC row).
pub const PQ_TX_BLOCK_KEY: &str = "pqTxBlock";
/// Custom genesis `config` key of [`ChainSpec::pq_fixed_verify_block`] (not a geth-XDC row).
pub const PQ_FIXED_VERIFY_BLOCK_KEY: &str = "pqFixedVerifyBlock";
/// Custom genesis `config` key of [`ChainSpec::pq_verify_block`]: devnet-only generic `PQ_VERIFY` at 0x0101.
pub const PQ_VERIFY_BLOCK_KEY: &str = "pqVerifyBlock";
/// Custom genesis `config` key of [`ChainSpec::pq_v05_stage1_block`]: devnet-only v0.5 Stage 1 (registration open).
pub const PQ_V05_STAGE1_BLOCK_KEY: &str = "pqV05Stage1Block";
/// Custom genesis `config` key of [`ChainSpec::pq_v05_stage2_block`]: devnet-only v0.5 Stage 2 (hybrid consensus).
pub const PQ_V05_STAGE2_BLOCK_KEY: &str = "pqV05Stage2Block";
/// Custom genesis `config` key of [`ChainSpec::pq_v05_stage3_block`]: devnet-only v0.5 Stage 3 (ECDSA freeze).
pub const PQ_V05_STAGE3_BLOCK_KEY: &str = "pqV05Stage3Block";
/// Custom genesis `config` key of [`ChainSpec::pq_v05_stage4_block`]: devnet-only v0.5 Stage 4 (pure PQ).
pub const PQ_V05_STAGE4_BLOCK_KEY: &str = "pqV05Stage4Block";
/// Custom genesis `config` key of [`ChainSpec::pq_registry_upgrade_block`]: scheduled fork block
/// that upgrades the standalone `PQRegistry` (`0x009b`) runtime bytecode in place.
pub const PQ_REGISTRY_UPGRADE_BLOCK_KEY: &str = "pqRegistryUpgradeBlock";
/// Scheduled QNet (chain 5051) fork block upgrading `0x009b` `PQRegistry` bytecode in place while
/// preserving live block 0 (`0xe643d6e6...`) and all existing chain state.
pub const QNET_PQ_REGISTRY_UPGRADE_BLOCK: u64 = 46_500;
/// Custom genesis `config` key of [`ChainSpec::pq_registry_v2_upgrade_block`]: scheduled fork block
/// upgrading `0x009b` `PQRegistry` in place to the v2 runtime (`voterNonces` in slot 13 +
/// rejecting registered voters as onboard owners) while preserving slots 0..12.
pub const PQ_REGISTRY_V2_UPGRADE_BLOCK_KEY: &str = "pqRegistryV2UpgradeBlock";
/// Scheduled QNet (chain 5051) fork block upgrading `0x009b` `PQRegistry` from the 18,938-byte v1
/// runtime (installed at block 46,500) to the 19,102-byte v2 runtime (`voterNonces` slot 13).
pub const QNET_PQ_REGISTRY_V2_UPGRADE_BLOCK: u64 = 57780;
/// Custom genesis `config` key of [`ChainSpec::pq_verify_extended_block`]: scheduled fork block
/// exposing all remaining Rust `pq_scheme` algorithms (`0x0009..=0x0015`) on `0x0101` `PQ_VERIFY`
/// and raising the `0x0101` input cap from 24 KiB to 64 KiB.
pub const PQ_VERIFY_EXTENDED_BLOCK_KEY: &str = "pqVerifyExtendedBlock";
/// Scheduled QNet (chain 5051) fork block activating extended `0x0101` `PQ_VERIFY` (`0x0009..=0x0015`
/// and 64 KiB input cap) while keeping historical blocks `0..55000` bit-exact.
pub const QNET_PQ_VERIFY_EXTENDED_BLOCK: u64 = 55_000;
/// Custom genesis `config` key of [`ChainSpec::pq_v05_equivocation_policy`]: devnet-only v0.5
/// PQ equivocation penalty and `PQRegistry` key retirement policy (object; absent = disabled).
pub const PQ_V05_EQUIVOCATION_POLICY_KEY: &str = "pqV05EquivocationPolicy";
/// Custom genesis `config` key of [`ChainSpec::pq_backup_switch_block`] (not a geth-XDC row).
pub const PQ_BACKUP_SWITCH_BLOCK_KEY: &str = "pqBackupSwitchBlock";
/// Custom genesis `config` key of [`PqReadiness::block`] (not a geth-XDC row).
pub const PQ_READINESS_BLOCK_KEY: &str = "pqReadinessBlock";
/// Custom genesis `config` key of the optional minimum rule of [`ChainSpec::pq_readiness`]: an object
/// with `minRegistered`, `floor` and `lastStartBlock`, each optional (not a geth-XDC row).
pub const PQ_READINESS_RULE_KEY: &str = "pqReadinessRule";
/// Custom genesis `config` key of [`ChainSpec::pq_strict_block`] (not a geth-XDC row).
pub const PQ_STRICT_BLOCK_KEY: &str = "pqStrictBlock";
/// Custom genesis `config` key of the post-quantum signature profile row, read only in a build with
/// the `pq-profiles-lab` feature (not a geth-XDC row). A build without the feature refuses a genesis
/// that carries it, so a chain cannot start under a profile its nodes cannot read.
pub const PQ_PROFILE_KEY: &str = "xonePqProfileLab";
/// Custom genesis `config` key of [`ChainSpec::restricted_ecrecover`] (not a geth-XDC row).
pub const RESTRICTED_ECRECOVER_KEY: &str = "restrictedEcrecoverBlock";
/// Custom genesis `config` key of [`ChainSpec::set_self_delegate`] (not a geth-XDC row).
pub const SET_SELF_DELEGATE_KEY: &str = "setSelfDelegateBlock";
/// Custom genesis `config` key of [`ChainSpec::receipt_gas_fix`] (not a geth-XDC row).
pub const RECEIPT_GAS_FIX_KEY: &str = "receiptGasFixBlock";
/// Custom genesis `config` key of [`ChainSpec::frame_fee_burn`] (not a geth-XDC row): `"coinbase"`
/// (the default) or `"burn"`. Only on an XDC genesis that sets `bogotaTime`.
pub const XDC_FRAME_FEE_RULE_KEY: &str = "xdcFrameFeeRule";
/// Custom genesis `config` key of [`ChainSpec::eip8151_base_2800_time`] (devnet only, not a geth
/// row): the timestamp from which the EIP-8151 ECRECOVER base is 2,800 (ethereum/EIPs#12854). Needs
/// `bogotaTime`; refused on public Ethereum networks and on XDC.
pub const EIP8151_BASE_2800_TIME_KEY: &str = "eip8151Base2800Time";
/// Custom genesis `config` key of [`ChainSpec::eip8131_time`] (devnet only, not a geth row): the
/// timestamp from which EIP-8131 applies. Needs `amsterdamTime`; refused on public Ethereum networks and
/// on XDC.
pub const EIP8131_TIME_KEY: &str = "eip8131Time";
/// Custom genesis `config` key of [`ChainSpec::eip3298_time`] (devnet only, not a geth row): the
/// timestamp from which EIP-3298 applies. Needs `amsterdamTime`; refused on public Ethereum networks and
/// on XDC.
pub const EIP3298_TIME_KEY: &str = "eip3298Time";
/// Custom genesis `config` key of [`ChainSpec::eip7709_time`] (devnet only, not a geth row): the
/// timestamp from which EIP-7709 applies. Needs `pragueTime`; refused on public Ethereum networks and on
/// XDC.
pub const EIP7709_TIME_KEY: &str = "eip7709Time";
/// Custom genesis `config` key of [`ChainSpec::eip8116_time`] (devnet only): the
/// timestamp from which EIP-8116 applies. Needs `amsterdamTime`; refused on public Ethereum networks
/// and on XDC.
pub const EIP8116_TIME_KEY: &str = "eip8116Time";
/// Custom genesis `config` key of [`ChainSpec::lean_sphincs_160`] (not a geth-XDC row): `"144"` (the
/// default, hegota-devnet-0's set) or `"160"` (the 160-bit set of ethereum/lean-sphincs `b8baf1bf`,
/// for a next devnet). Only on a genesis that sets `bogotaTime`; never on chain ids 50 and 51.
pub const LEAN_SPHINCS_SET_KEY: &str = "xoneLeanSphincsSet";

/// The signature pair of a profile: an ECDSA signature then one post-quantum signature.
#[cfg(feature = "pq-profiles-lab")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
pub enum PqPair {
    /// leanXMSS, 144-bit profile: 36-byte key, 1,894-byte signature, a leaf range per key.
    #[serde(rename = "ecdsa+leanxmss")]
    EcdsaLeanXmss,
    /// leanXMSS, 160-bit profile (leanEthereum/leanVM#1182): 40-byte key, 2,264-byte signature, a leaf range per key.
    #[serde(rename = "ecdsa+leanxmss160")]
    EcdsaLeanXmss160,
    /// ML-DSA-65: 1,952-byte key, 3,309-byte signature, no leaf.
    #[serde(rename = "ecdsa+mldsa65")]
    EcdsaMlDsa65,
    /// Falcon-512 (round 3, scheme row 0x0009): 897-byte key, 666-byte padded signature, no leaf.
    #[serde(rename = "ecdsa+falcon512")]
    EcdsaFalcon512,
    /// Falcon-1024 (round 3, scheme row 0x000a): 1,793-byte key, 1,280-byte padded signature, no leaf.
    #[serde(rename = "ecdsa+falcon1024")]
    EcdsaFalcon1024,
}

#[cfg(feature = "pq-profiles-lab")]
impl PqPair {
    /// `(public key bytes, signature bytes)` of the post-quantum half. This crate holds no library, so
    /// the values are literals: `tests/pq_profile.rs` pins them (`pair_sizes_are_pinned`), and
    /// `xone-pq-profile` checks the same numbers against the library constants on its own pair type.
    pub const fn sizes(self) -> (usize, usize) {
        match self {
            Self::EcdsaLeanXmss => (36, 1_894),
            Self::EcdsaLeanXmss160 => (40, 2_264),
            Self::EcdsaMlDsa65 => (1_952, 3_309),
            Self::EcdsaFalcon512 => (897, 666),
            Self::EcdsaFalcon1024 => (1_793, 1_280),
        }
    }

    /// Whether a key of the pair has a leaf range.
    pub const fn stateful(self) -> bool {
        matches!(self, Self::EcdsaLeanXmss | Self::EcdsaLeanXmss160)
    }
}

/// What a timeout signs. A parameter of the profile, never fixed in code.
#[cfg(feature = "pq-profiles-lab")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
pub enum TimeoutForm {
    #[serde(rename = "withGap")]
    WithGap,
    #[serde(rename = "roundOnly")]
    RoundOnly,
}

/// How a leanXMSS leaf follows from the message. `CarriedCounter` has no specification yet, so a
/// genesis that names it is refused at load.
#[cfg(feature = "pq-profiles-lab")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum LeafRule {
    /// `leaf = 1 + stride * (round - origin_round) + slot`; `stride` is 3 or 4.
    Fixed {
        origin_round: u64,
        stride: u8,
    },
    CarriedCounter,
}

/// Which committee a switch-round message is checked against.
#[cfg(feature = "pq-profiles-lab")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
pub enum SwitchCommittee {
    #[serde(rename = "headView")]
    HeadView,
    #[serde(rename = "fromRound")]
    FromRound,
}

/// How the signer list of a certificate is checked. `ExactOrder` has no specification yet, so a
/// genesis that names it is refused at load.
#[cfg(feature = "pq-profiles-lab")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
pub enum RosterCheck {
    #[serde(rename = "setOnly")]
    SetOnly,
    #[serde(rename = "exactOrder")]
    ExactOrder,
}

/// What a verifier does with a message whose inputs it does not have yet.
#[cfg(feature = "pq-profiles-lab")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
pub enum MissingInputs {
    /// Not counted, not refused: the message stays pending.
    #[serde(rename = "pendingNotCounted")]
    PendingNotCounted,
}

/// One masternode of the genesis key table.
#[cfg(feature = "pq-profiles-lab")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqKeyRow {
    pub address: Address,
    pub public_key: alloy_primitives::Bytes,
    /// First and last leaf this key may sign: present for leanXMSS, absent for ML-DSA-65.
    #[serde(default)]
    pub leaves: Option<(u32, u32)>,
    /// Leaf-0 proof of possession of `public_key` for `address` (`xone_pq_profile::pop`). Optional
    /// in the file, required at load: a row without a valid one is refused.
    #[serde(default)]
    pub pop: Option<alloy_primitives::Bytes>,
}

/// The post-quantum signature profile of a chain, from genesis. Every field is required and none
/// has a default. This crate checks shape only (lengths, ranges, the key-set digest); it does not
/// decode a key, and nothing reads the profile yet.
#[cfg(feature = "pq-profiles-lab")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqProfile {
    pub profile_id: u32,
    pub fork_id: u32,
    pub pair: PqPair,
    pub timeout_form: TimeoutForm,
    pub leaf_rule: LeafRule,
    pub switch_committee: SwitchCommittee,
    #[serde(rename = "rosterCheck")]
    pub roster: RosterCheck,
    pub missing_inputs: MissingInputs,
    pub keyset_version: u32,
    /// keccak256 over [`PqProfile::keys`] in file order, per row `address || u16 pk_len || pk ||
    /// u32 first_leaf || u32 last_leaf || u16 pop_len || pop` (big-endian; both leaves 0 when the row
    /// has none, `pop_len` 0 when it has no proof).
    pub keyset_hash: B256,
    pub keys: Vec<PqKeyRow>,
    /// The key sets that follow [`PqProfile::keys`] (`docs/pq/proposals/leanxmss-key-rotation.md`
    /// option A): each is valid from its `from_epoch` until the next one. Empty (the default) keeps the
    /// genesis key set for the whole chain. Checked at load: versions count up by one, epochs go up,
    /// the same addresses, only new keys, a proof of possession per row and, for leanXMSS, the range
    /// rules of section 3.3.
    #[serde(default)]
    pub next_keysets: Vec<PqKeyset>,
}

/// A key set of the profile that takes over at an epoch switch ([`PqProfile::next_keysets`]).
#[cfg(feature = "pq-profiles-lab")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqKeyset {
    pub keyset_version: u32,
    /// The first epoch (as `profile::epoch_number` counts it from the round) this key set signs.
    pub from_epoch: u64,
    /// [`PqProfile::compute_keyset_hash`] of [`Self::keys`].
    pub keyset_hash: B256,
    /// The `originRound` of the fixed leaf rule for this key set: the leaf count restarts here, so a
    /// new key covers leaves `0..=n` for its own run only (leaf 0 is its proof of possession) and its
    /// build cost does not grow with the age of the chain. Absent: the profile's origin, the count goes
    /// on. At or before the first round of `from_epoch` (checked at load).
    #[serde(default)]
    pub origin_round: Option<u64>,
    pub keys: Vec<PqKeyRow>,
}

/// The key set in force for one epoch: its version, hash and rows.
#[cfg(feature = "pq-profiles-lab")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeysetRef<'a> {
    pub keyset_version: u32,
    /// The first epoch of the key set; 0 for the genesis set.
    pub from_epoch: u64,
    /// The profile's leaf rule with this key set's origin ([`PqKeyset::origin_round`]).
    pub leaf_rule: LeafRule,
    pub keyset_hash: B256,
    pub keys: &'a [PqKeyRow],
}

#[cfg(feature = "pq-profiles-lab")]
impl PqProfile {
    /// The first 4 bytes of keccak256 over every field of the row that changes what a signature
    /// means or which keys sign: ids, pair, the four rule choices, the keyset version and hash (which
    /// commits the keys). Peers compare it in the RLPx Hello (`xprof` capability), so two nodes
    /// with different rows refuse each other before any consensus message.
    pub fn tag(&self) -> u32 {
        let mut b = Vec::with_capacity(64);
        b.extend_from_slice(&self.profile_id.to_be_bytes());
        b.extend_from_slice(&self.fork_id.to_be_bytes());
        b.push(match self.pair {
            PqPair::EcdsaLeanXmss => 0,
            PqPair::EcdsaMlDsa65 => 1,
            PqPair::EcdsaFalcon512 => 2,
            PqPair::EcdsaFalcon1024 => 3,
            PqPair::EcdsaLeanXmss160 => 4,
        });
        b.push(match self.timeout_form {
            TimeoutForm::WithGap => 0,
            TimeoutForm::RoundOnly => 1,
        });
        match self.leaf_rule {
            LeafRule::Fixed {
                origin_round,
                stride,
            } => {
                b.push(0);
                b.extend_from_slice(&origin_round.to_be_bytes());
                b.push(stride);
            }
            LeafRule::CarriedCounter => b.push(1),
        }
        b.push(match self.switch_committee {
            SwitchCommittee::HeadView => 0,
            SwitchCommittee::FromRound => 1,
        });
        b.push(match self.roster {
            RosterCheck::SetOnly => 0,
            RosterCheck::ExactOrder => 1,
        });
        b.push(match self.missing_inputs {
            MissingInputs::PendingNotCounted => 0,
        });
        b.extend_from_slice(&self.keyset_version.to_be_bytes());
        b.extend_from_slice(self.keyset_hash.as_slice());
        // only when there are any, so the tag of a row without rotation is unchanged
        for k in &self.next_keysets {
            b.extend_from_slice(&k.keyset_version.to_be_bytes());
            b.extend_from_slice(&k.from_epoch.to_be_bytes());
            b.extend_from_slice(&k.origin_round.unwrap_or(u64::MAX).to_be_bytes());
            b.extend_from_slice(k.keyset_hash.as_slice());
        }
        let h = alloy_primitives::keccak256(&b);
        u32::from_be_bytes([h[0], h[1], h[2], h[3]])
    }

    /// The key set in force in `epoch`: the last of [`Self::next_keysets`] whose `from_epoch` is at
    /// or below it, else the genesis set.
    pub fn keyset_at(&self, epoch: u64) -> KeysetRef<'_> {
        self.keysets()
            .filter(|k| k.from_epoch <= epoch)
            .last()
            .unwrap_or_else(|| self.genesis_keyset())
    }

    fn genesis_keyset(&self) -> KeysetRef<'_> {
        KeysetRef {
            keyset_version: self.keyset_version,
            from_epoch: 0,
            leaf_rule: self.leaf_rule,
            keyset_hash: self.keyset_hash,
            keys: &self.keys,
        }
    }

    /// Every key set in order: the genesis set, then [`Self::next_keysets`].
    pub fn keysets(&self) -> impl Iterator<Item = KeysetRef<'_>> {
        std::iter::once(self.genesis_keyset()).chain(self.next_keysets.iter().map(|k| KeysetRef {
            keyset_version: k.keyset_version,
            from_epoch: k.from_epoch,
            leaf_rule: match (self.leaf_rule, k.origin_round) {
                (LeafRule::Fixed { stride, .. }, Some(origin_round)) => LeafRule::Fixed {
                    origin_round,
                    stride,
                },
                (rule, _) => rule,
            },
            keyset_hash: k.keyset_hash,
            keys: &k.keys,
        }))
    }

    /// The digest [`PqProfile::keyset_hash`] must equal.
    pub fn compute_keyset_hash(keys: &[PqKeyRow]) -> B256 {
        let mut buf = Vec::new();
        for k in keys {
            buf.extend_from_slice(k.address.as_slice());
            // a key longer than u16 is refused at load; the cast cannot truncate a valid row
            buf.extend_from_slice(
                &u16::try_from(k.public_key.len())
                    .unwrap_or(u16::MAX)
                    .to_be_bytes(),
            );
            buf.extend_from_slice(&k.public_key);
            let (lo, hi) = k.leaves.unwrap_or((0, 0));
            buf.extend_from_slice(&lo.to_be_bytes());
            buf.extend_from_slice(&hi.to_be_bytes());
            let pop = k.pop.as_ref().map_or(&[][..], |b| b.as_ref());
            buf.extend_from_slice(&u16::try_from(pop.len()).unwrap_or(u16::MAX).to_be_bytes());
            buf.extend_from_slice(pop);
        }
        alloy_primitives::keccak256(&buf)
    }
}

/// geth uses this block number for forks that are declared but not scheduled.
pub const UNSCHEDULED_BLOCK: u64 = 99_999_999_999;

/// Mainnet tokenomics, the default of generated private chains.
pub mod tokenomics;

/// Activation of a fork by block number.
///
/// There is deliberately no "missing" state: a built-in network states every
/// fork explicitly, and a custom genesis must go through
/// [`ForkBlock::required`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkBlock {
    /// Active from this block on.
    At(u64),
    /// Declared with geth's far-future placeholder (`99_999_999_999`); never active.
    Unscheduled,
    /// Absent from the chain config (geth `nil`); never active.
    Never,
}

/// The PQ readiness gate of XDPoS 2.0 (`docs/pq/apothem-activation.md` section 3): from
/// the epoch switch at or after `block`, a candidate without an active vote key is left out of the
/// next masternode set, unless fewer than [`Self::required`] candidates are registered, in which
/// case the switch keeps today's set and the check repeats at the next switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqReadiness {
    /// The first epoch-switch block of the gate: a multiple of the epoch, at or after `pqConsensusBlock`.
    pub block: u64,
    /// Registered candidates needed. `None`: `ceil(2/3 x the masternode count of the previous epoch)`.
    pub min_registered: Option<u64>,
    /// No start with fewer registered candidates than this, whatever the other values say.
    pub floor: u64,
    /// `H_max`: from this epoch-switch block only the floor applies, so that a minority of
    /// operators cannot defer the gate for ever. A multiple of the epoch, at or after `block`.
    pub last_start_block: Option<u64>,
}

impl PqReadiness {
    /// The floor when the rule does not set one (option A of section 3.1: `max(4, ceil(2/3 x n))`).
    pub const DEFAULT_FLOOR: u64 = 4;

    /// Registered candidates needed at the epoch switch `switch`, given the masternode count of
    /// the previous epoch.
    pub fn required(&self, prev_count: usize, switch: u64) -> usize {
        let n = |v: u64| usize::try_from(v).unwrap_or(usize::MAX);
        let floor = n(self.floor);
        if self.last_start_block.is_some_and(|h| switch >= h) {
            return floor;
        }
        let want = self
            .min_registered
            .map_or_else(|| prev_count.saturating_mul(2).div_ceil(3), n);
        floor.max(want)
    }
}

impl Error {
    fn invalid(field: &'static str, value: &str) -> Self {
        Self::InvalidValue {
            field,
            value: value.to_owned(),
        }
    }
}

impl ForkBlock {
    pub fn is_active(self, number: u64) -> bool {
        matches!(self, Self::At(at) if number >= at)
    }

    /// Read one row of the generated table: an absent key is an error, `null`
    /// is geth `nil` ([`ForkBlock::Never`]) and geth's far-future placeholder is
    /// [`ForkBlock::Unscheduled`]. Values are decimal strings.
    fn from_table(
        table: &BTreeMap<String, Option<String>>,
        key: &'static str,
    ) -> Result<Self, Error> {
        match table.get(key).ok_or(Error::MissingFork(key))? {
            None => Ok(Self::Never),
            Some(v) => match v.parse::<u64>() {
                Ok(UNSCHEDULED_BLOCK) => Ok(Self::Unscheduled),
                Ok(n) => Ok(Self::At(n)),
                Err(_) => Err(Error::invalid(key, v)),
            },
        }
    }

    /// Value of a fork a custom genesis must define; absence is a start-up error.
    pub fn required(field: &'static str, block: Option<u64>) -> Result<Self, Error> {
        block.map(Self::At).ok_or(Error::MissingFork(field))
    }
}

/// An error for any non-null key of `table` outside `known`: geth sets a fork
/// this crate has no field for, so it must not be dropped silently.
fn reject_unmodelled(
    table: &BTreeMap<String, Option<String>>,
    known: &[&str],
) -> Result<(), Error> {
    match table.iter().find(|(k, v)| {
        v.is_some()
            && !known.contains(&k.as_str())
            && !crate::eip7910::BLOCK_FORKS.contains(&k.as_str())
    }) {
        Some((k, _)) => Err(Error::UnmodelledFork(k.clone())),
        None => Ok(()),
    }
}

// One list drives the struct, the loader and the row listing, so a new fork
// cannot be added to one and forgotten in another. `name = "jsonKey"`.
macro_rules! chain_spec {
    ($($fork:ident = $key:literal),* $(,)?) => {
        /// Chain id, fork schedule and XDPoS parameters of one network.
        #[derive(Debug, Clone, PartialEq)]
        pub struct ChainSpec {
            pub chain_id: u64,
            $(pub $fork: ForkBlock,)*
            /// Activations geth really uses; see [`Effective`].
            pub effective: Effective,
            pub xdpos: XdposConfig,
            /// `Genesis.ToBlock().Hash()` at the pin.
            pub genesis_hash: B256,
            /// `Genesis.ToBlock().Root()` at the pin.
            pub genesis_state_root: B256,
            /// Official EEST / Ethereum fork order: EIP-2028 at Istanbul, EIP-2929 at
            /// Berlin, no XDCx precompiles or XDC TIP couplings. Default false.
            pub ethereum_rules: bool,
            /// EIP-7910 / EIP-2124 material from a Hive/geth genesis (`None` on XDC tables).
            pub eip7910: Option<Eip7910>,
            /// Public Ethereum fork schedule for the eth/69+ Status handshake (empty on XDC).
            pub fork_schedule: ForkSchedule,
            /// `trc21IssuerSMC` of a custom genesis (geth `params/config.go`); `None` keeps the chain-id default.
            pub trc21_issuer: Option<alloy_primitives::Address>,
            /// `zeroNonceStorageAccounts` of an Ethereum genesis (EIP-8253): accounts with no code, a zero
            /// nonce and non-empty storage; their nonce becomes 1 in the Bogota fork block.
            pub zero_nonce_storage_accounts: Vec<alloy_primitives::Address>,
            /// xOne-only row ([`WIDE_BALANCE_FIX_KEY`]), canonical XDPoSChain v3: SELFDESTRUCT moves the
            /// whole wide balance, not its low 256 bits. The geth-XDC pin and v2.7.1 move the
            /// low part only. Never on a built-in network; a custom genesis may set it.
            pub wide_balance_fix: ForkBlock,
            /// xOne-only row ([`COINBASE_OWNER_PER_TX_KEY`]), canonical XDPoSChain v3: the fee owner is
            /// read from the live state before each transaction (`ApplyTransactionWithEVM`), not once
            /// from the parent state. Apothem: 83,600,000, its TIPUpgradePenalty block, as the
            /// reference geth-XDC release. Never on the other built-in networks; a custom
            /// genesis may set it.
            pub coinbase_owner_per_tx: ForkBlock,
            /// xOne-only row ([`EIP7997_FACTORY_KEY`]): the first block of the EIP-7997 factory install
            /// (geth-XDC `ApplyEIP7997HardFork`, XDPoSChain #3054). `None` follows `amsterdam`, as
            /// geth-XDC does; a custom genesis may move it, or set null for a devnet recorded before
            /// geth-XDC took the install.
            pub eip7997_factory: Option<ForkBlock>,
            /// xOne-only devnet row ([`PQ_BLOCK_KEY`]): the PQ verify precompiles
            /// (`PrecompileRow::pq_devnet`) from this block, only in a build with the default-off
            /// `pq-devnet` feature. Never on every built-in network; only a custom genesis on
            /// another chain id may set it.
            pub pq_block: ForkBlock,
            /// xOne-only devnet row ([`PQ_CONSENSUS_BLOCK_KEY`]): the hybrid consensus scheme
            /// for every epoch whose switch block is at or after this block
            /// ([`ChainSpec::is_pq_consensus_gap`]), only in a `pq-devnet` build. Never on every
            /// built-in network.
            pub pq_consensus_block: ForkBlock,
            /// xOne-only devnet row ([`PQ_TX_BLOCK_KEY`]): the PQ transaction rules
            /// (`XdcRules::pq_tx`) from this block, only in a `pq-devnet` build. Must be after
            /// [`ChainSpec::pq_block`]; allowed beside the legacy `pqDevnet` switch. Never on every
            /// built-in network.
            pub pq_tx_block: ForkBlock,
            /// xOne-only devnet row ([`PQ_FIXED_VERIFY_BLOCK_KEY`]): from this block the fixed-layout verify
            /// precompiles at 0x0026 (ML-DSA-87, EIP-8051) and 0x0101 (ML-DSA-44, BEP-736) exist
            /// (`PrecompileRow::pq_fixed_verify`) and the type `0x50` verify of ML-DSA-87 and ML-DSA-44
            /// costs the measured `PqSchemeInfo::fixed_verify_gas` (`XdcRules::pq_fixed_verify`), only in a
            /// `pq-devnet` build. Needs [`ChainSpec::pq_tx_block`] and is at or after it. Before it, and
            /// when it is never, the placeholder gas and no such precompile. Never on every built-in
            /// network.
            pub pq_fixed_verify_block: ForkBlock,
            /// Devnet-only row ([`PQ_VERIFY_BLOCK_KEY`]): from this block the generic `PQ_VERIFY`
            /// precompile at 0x0101 (`PrecompileRow::pq_verify`) is active in a `pq-devnet` build.
            /// Never on every built-in network.
            pub pq_verify_block: ForkBlock,
            /// Devnet-only v0.5 migration Stage 1 ([`PQ_V05_STAGE1_BLOCK_KEY`]): from this block
            /// PQ registration is open and ECDSA stays active. Never on every built-in network.
            pub pq_v05_stage1_block: ForkBlock,
            /// Devnet-only v0.5 migration Stage 2 ([`PQ_V05_STAGE2_BLOCK_KEY`]): from this block
            /// consensus is hybrid (PQ and ECDSA). At or after Stage 1. Never on every built-in network.
            pub pq_v05_stage2_block: ForkBlock,
            /// Devnet-only v0.5 migration Stage 3 ([`PQ_V05_STAGE3_BLOCK_KEY`]): from this block
            /// ECDSA is frozen and only PQ authorization remains. At or after Stage 2, and
            /// [`ChainSpec::pq_verify_block`] must be active at or before it. Never on every built-in network.
            pub pq_v05_stage3_block: ForkBlock,
            /// Devnet-only v0.5 migration Stage 4 ([`PQ_V05_STAGE4_BLOCK_KEY`]): from this block
            /// consensus verification is pure PQ (a PQ signature is required, ECDSA is no longer
            /// required). At or after Stage 3. Never on every built-in network.
            pub pq_v05_stage4_block: ForkBlock,
            /// Scheduled fork block ([`PQ_REGISTRY_UPGRADE_BLOCK_KEY`]) that upgrades standalone
            /// `PQRegistry` (`0x009b`) runtime bytecode in place while preserving existing storage
            /// and chain history.
            pub pq_registry_upgrade_block: ForkBlock,
            /// Scheduled fork block ([`PQ_REGISTRY_V2_UPGRADE_BLOCK_KEY`]) upgrading standalone
            /// `PQRegistry` (`0x009b`) in place to the v2 runtime (`voterNonces` in slot 13 +
            /// voter-as-owner guard) while preserving existing storage and chain history.
            pub pq_registry_v2_upgrade_block: ForkBlock,
            /// Scheduled fork block ([`PQ_VERIFY_EXTENDED_BLOCK_KEY`]) exposing Falcon-512/1024
            /// (`0x0009`-`0x000a`) and all 11 remaining FIPS 205 SLH-DSA sets (`0x000b..=0x0015`)
            /// on `0x0101` `PQ_VERIFY` and raising the input cap from 24 KiB to 64 KiB.
            pub pq_verify_extended_block: ForkBlock,
            /// `deadline1Block` of the standalone `PQRegistry` (`0x…009b`) genesis slot 0, bits
            /// 192..255. An epoch switch after this block leaves pool members without a valid PQ
            /// vote key out of the next masternode set. 0 disables it. Always 0 outside a
            /// `pq-devnet` build and on a genesis without a migration stage.
            pub pq_v05_deadline1_block: u64,
            /// xOne-only devnet row ([`PQ_BACKUP_SWITCH_BLOCK_KEY`]): the consensus kill switch of
            /// the SLH-DSA backup (`docs/pq/proposals/validators-qc-tc.md` section 3.7). From the epoch whose switch
            /// block is at or after this block, votes and timeouts count only with the SLH-DSA-SHA2-128s
            /// backup key whose commitment the role-key registry holds
            /// ([`ChainSpec::is_pq_backup_epoch`]), only in a `pq-devnet` build. A multiple of the epoch
            /// after [`ChainSpec::pq_consensus_block`]. Never on every built-in network.
            pub pq_backup_switch_block: ForkBlock,
            /// xOne-only devnet rule ([`PQ_READINESS_BLOCK_KEY`], [`PQ_READINESS_RULE_KEY`]): the PQ
            /// readiness gate of the epoch switch, only in a `pq-devnet` build. `None` on
            /// every built-in network.
            pub pq_readiness: Option<PqReadiness>,
            /// xOne-only devnet row ([`PQ_STRICT_BLOCK_KEY`]): from the epoch whose switch block is
            /// at or after this block, a masternode with no registered PQ key of a role counts
            /// like a revoked one: its classical-only vote, timeout or seal is refused. Before it
            /// (and without the row) such a masternode still signs classically, the fallback the
            /// white paper rules out after the fork ("no classical-only fallback"). A multiple of
            /// the epoch, at or after [`ChainSpec::pq_consensus_block`], only in a `pq-devnet`
            /// build. Never on every built-in network.
            pub pq_strict_block: ForkBlock,
            /// xOne-only devnet row ([`RESTRICTED_ECRECOVER_KEY`]): EIP-8151 restricted ECRECOVER
            /// under XDC rules from this block (`XdcRules::restricted_ecrecover`), priced with the
            /// EIP-2929 cold access. At or after `pragueBlock`; refused on chain ids 50 and 51 and on
            /// an Ethereum genesis. Never on every built-in network.
            pub restricted_ecrecover: ForkBlock,
            /// xOne-only devnet row ([`SET_SELF_DELEGATE_KEY`]): EIP-7851 `SETSELFDELEGATE` and
            /// the retired-key `0xef0101` delegation under XDC rules from this block
            /// (`XdcRules::set_self_delegate`). At or after `pragueBlock`; refused on chain ids 50
            /// and 51 and on an Ethereum genesis. Never on every built-in network.
            pub set_self_delegate: ForkBlock,
            /// xOne-only row ([`RECEIPT_GAS_FIX_KEY`]): from this block the receipt of a special
            /// transaction carries the receipt total, so `cumulativeGasUsed` never goes down in an
            /// Amsterdam block. Below it the receipt carries the EIP-8037 block gas
            /// `max(execution, state)`, as QNet 5051 history has. Never on every built-in network.
            pub receipt_gas_fix: ForkBlock,
            /// The fee rule of an EIP-8141 frame transaction ([`XDC_FRAME_FEE_RULE_KEY`]). `true`:
            /// Ethereum's, the base fee is burned and the priority fee goes to the coinbase (always so
            /// under Ethereum rules). `false`, the XDC default: the whole fee goes where XDC sends the
            /// fee of every other transaction (the coinbase owner from `TIPTRC21Fee`). Read only on an
            /// XDC genesis with `bogotaTime`; no built-in network has frame transactions.
            pub frame_fee_burn: bool,
            /// The leanSPHINCS parameter set behind the EIP-8141 leanSPHINCS verifier
            /// ([`LEAN_SPHINCS_SET_KEY`]): `false` is the 144-bit set of hegota-devnet-0, `true` the
            /// 160-bit set (OPEN upstream: EIP-8141 has not pinned it). `false` on every built-in
            /// network.
            pub lean_sphincs_160: bool,
            /// Devnet row ([`EIP8151_BASE_2800_TIME_KEY`]): from this timestamp the EIP-8151 ECRECOVER
            /// charges a base of 2,800 instead of 3,000 (`XdcRules::eip8151_base_2800` in xone-evm), as
            /// the EIP text has it since ethereum/EIPs#12854. Bogota alone keeps 3,000, the price
            /// `hegota-devnet-0` runs. At or after `bogotaTime`; refused on Ethereum mainnet, Sepolia,
            /// Holesky and Hoodi and on every XDC genesis. `None` on every built-in network.
            pub eip8151_base_2800_time: Option<u64>,
            /// Devnet row ([`EIP8131_TIME_KEY`]): EIP-8131 (unified transaction content floor) from
            /// this timestamp, under Ethereum rules with Amsterdam active (`XdcRules::eip8131` in
            /// xone-evm). At or after `amsterdamTime`; refused on Ethereum mainnet, Sepolia, Holesky and
            /// Hoodi and on every XDC genesis. `None` on every built-in network.
            pub eip8131_time: Option<u64>,
            /// Devnet row ([`EIP3298_TIME_KEY`]): EIP-3298 (remove the storage-clear refund and the
            /// refund cap) from this timestamp, under Ethereum rules with Amsterdam active
            /// (`XdcRules::eip3298` in xone-evm). At or after `amsterdamTime`; refused on Ethereum
            /// mainnet, Sepolia, Holesky and Hoodi and on every XDC genesis. `None` on every
            /// built-in network.
            pub eip3298_time: Option<u64>,
            /// Devnet row ([`EIP7709_TIME_KEY`]): EIP-7709 (BLOCKHASH reads the EIP-2935 history contract
            /// storage at SLOAD prices) from this timestamp, under Ethereum rules with Prague active
            /// (`XdcRules::eip7709` in xone-evm). At or after `pragueTime`; refused on Ethereum mainnet,
            /// Sepolia, Holesky and Hoodi and on every XDC genesis. `None` on every built-in network.
            pub eip7709_time: Option<u64>,
            /// Devnet row ([`EIP8116_TIME_KEY`]): EIP-8116 (the receipt's gas field is the
            /// transaction's own gas, and JSON-RPC `logIndex` is the index in that receipt) from
            /// this timestamp, under Ethereum rules with Amsterdam active. At or after
            /// `amsterdamTime`; refused on Ethereum mainnet, Sepolia, Holesky and Hoodi and on every
            /// XDC genesis. `None` on every built-in network.
            pub eip8116_time: Option<u64>,
            /// Lab row ([`PQ_PROFILE_KEY`]): the post-quantum signature profile of a custom chain,
            /// from genesis. Only in a build with the `pq-profiles-lab` feature. `None` on every
            /// built-in network; no consensus code reads it yet.
            #[cfg(feature = "pq-profiles-lab")]
            pub pq_profile: Option<PqProfile>,
            /// Chain PQ policy row ([`PQ_POLICY_KEY`]): the account scheme ids of type `0x50`, the
            /// consensus pair, the minimum NIST category and the activation heights, checked at load
            /// against this build's scheme table. Only in a build with `pq-devnet` or
            /// `pq-profiles-lab`; `None` on every built-in network.
            pub pq_policy: Option<PqPolicy>,
            /// Devnet-only v0.5 PQ equivocation policy ([`PQ_V05_EQUIVOCATION_POLICY_KEY`]):
            /// penalty mode, `PQRegistry` key retirement toggle and activation block for verified
            /// PQ vote/seal equivocation evidence. Disabled on every built-in network, outside a
            /// `pq-devnet` build and on Ethereum rules.
            pub pq_v05_equivocation_policy: PqEquivocationPolicy,
        }

        impl ChainSpec {
    /// The V2 seal digest of `h` (geth `sealHash`): [`V2::sig_hash`], the default digest without a V2 section.
    pub fn v2_sig_hash(&self, h: &xone_primitives::Header) -> alloy_primitives::B256 {
        match &self.xdpos.v2 {
            Some(v) => v.sig_hash(h),
            None => h.v2_sig_hash(),
        }
    }

    /// The creator of V2 block `h` (geth `Author`): [`V2::signer`], the default seal without a V2 section.
    pub fn v2_signer(
        &self,
        h: &xone_primitives::Header,
    ) -> Result<alloy_primitives::Address, xone_primitives::SealError> {
        match &self.xdpos.v2 {
            Some(v) => v.signer(h),
            None => h.v2_signer(),
        }
    }

    /// The post-quantum signature profile row of the genesis, if the chain has one.
    #[cfg(feature = "pq-profiles-lab")]
    pub fn pq_profile(&self) -> Option<&PqProfile> {
        self.pq_profile.as_ref()
    }

    /// The chain PQ policy row of the genesis, if the chain has one.
    pub fn pq_policy(&self) -> Option<&PqPolicy> {
        self.pq_policy.as_ref()
    }

    /// The PQ scheme id of the hybrid consensus half (`pq-devnet` votes, timeouts, QCs and seals):
    /// the policy row's consensus pair ([`PolicyPair::scheme_id`]), ML-DSA-65 (`0x0002`) without a
    /// row. Only a custom genesis carries a row, so every built-in network stays ML-DSA-65.
    pub fn pq_consensus_id(&self) -> u16 {
        self.pq_policy
            .as_ref()
            .map_or(0x0002, |p| p.consensus.pair.scheme_id())
    }

    /// [`PqProfile::tag`] of the chain's profile row; `None` without a row (and in a build without
    /// `pq-profiles-lab`, which refuses a genesis that has one).
    pub fn pq_profile_tag(&self) -> Option<u32> {
        #[cfg(feature = "pq-profiles-lab")]
        {
            self.pq_profile.as_ref().map(PqProfile::tag)
        }
        #[cfg(not(feature = "pq-profiles-lab"))]
        {
            None
        }
    }

    /// Whether either PQ row is scheduled: the chain has the role-key registry,
    /// the PQ size limits and the hybrid key machinery. False on every built-in network.
    pub fn pq_devnet(&self) -> bool {
        matches!(self.pq_block, ForkBlock::At(_)) || matches!(self.pq_consensus_block, ForkBlock::At(_))
    }

    /// The legacy `pqDevnet` switch: `true` puts both PQ rows at block 0, `false` leaves both never.
    pub fn set_pq_devnet(&mut self, on: bool) {
        let row = if on { ForkBlock::At(0) } else { ForkBlock::Never };
        (self.pq_block, self.pq_consensus_block) = (row, row);
    }

    /// Whether the epoch with switch block `switch_block` refuses classical-only signatures from
    /// masternodes with no registered PQ key ([`Self::pq_strict_block`]).
    pub fn is_pq_strict_switch(&self, switch_block: u64) -> bool {
        self.pq_strict_block.is_active(switch_block)
    }

    /// Whether the epoch whose pool gap block `gap` fixes is hybrid: its switch block is at or after
    /// [`Self::pq_consensus_block`]. That row is a multiple of the epoch (or 0), and an epoch switch
    /// block `s` has its gap block at `s - s % epoch - gap`, so the gap block alone decides it and
    /// the scheme never changes inside an epoch.
    pub fn is_pq_consensus_gap(&self, gap: u64) -> bool {
        let switch = gap.saturating_add(self.xdpos.gap);
        self.pq_consensus_block.is_active(switch) || self.pq_v05_stage2_block.is_active(switch)
    }

    /// Whether the epoch whose pool gap block `gap` fixes is in v0.5 Stage 4 (pure PQ): its
    /// switch block is at or after [`Self::pq_v05_stage4_block`]. Always `false` outside a
    /// `pq-devnet` build.
    pub fn is_pq_v05_pure_pq_gap(&self, gap: u64) -> bool {
        cfg!(feature = "pq-devnet")
            && !self.ethereum_rules
            && self
                .pq_v05_stage4_block
                .is_active(gap.saturating_add(self.xdpos.gap))
    }

    /// Whether `number` is after the v0.5 `deadline1Block` read from the genesis registry
    /// ([`Self::pq_v05_deadline1_block`]), with `deadline1Block > 0`. From the epoch switch after
    /// it, pool members without a valid PQ vote key are left out of the next masternode set.
    pub fn is_after_pq_v05_deadline1(&self, number: u64) -> bool {
        self.pq_v05_deadline1_block > 0 && number > self.pq_v05_deadline1_block
    }

    /// Whether votes and timeouts of the epoch window that starts at `window_start` (a multiple of
    /// the epoch: `pq_registry::epoch_index` times the epoch) count with the backup family:
    /// [`Self::pq_backup_switch_block`] is a multiple of the epoch, so one epoch never mixes families.
    pub fn is_pq_backup_epoch(&self, window_start: u64) -> bool {
        self.pq_backup_switch_block.is_active(window_start)
    }

    /// The readiness gate of the epoch whose pool gap block `gap` fixes: its switch block (as in
    /// [`Self::is_pq_consensus_gap`]) is at or after [`PqReadiness::block`].
    pub fn pq_readiness_at_gap(&self, gap: u64) -> Option<&PqReadiness> {
        let switch = gap.saturating_add(self.xdpos.gap);
        self.pq_readiness.as_ref().filter(|r| switch >= r.block)
    }

    /// The rules of explicit PQ rows: `pqBlock <= pqConsensusBlock` (never counts as infinite),
    /// and `pqConsensusBlock` a multiple of the epoch above the V2 switch block.
    pub fn check_pq_rows(&self) -> Result<(), Error> {
        let order = |f: ForkBlock| match f {
            ForkBlock::At(n) => n,
            _ => u64::MAX,
        };
        if order(self.pq_block) > order(self.pq_consensus_block) {
            return Err(Error::InvalidValue {
                field: PQ_BLOCK_KEY,
                value: format!("{:?} is after {PQ_CONSENSUS_BLOCK_KEY} {:?}", self.pq_block, self.pq_consensus_block),
            });
        }
        if let ForkBlock::At(c) = self.pq_consensus_block {
            let switch = self.xdpos.v2.as_ref().map(|v| v.switch_block);
            if !switch.is_some_and(|s| c > s) || self.xdpos.epoch == 0 || c % self.xdpos.epoch != 0 {
                return Err(Error::InvalidValue {
                    field: PQ_CONSENSUS_BLOCK_KEY,
                    value: format!(
                        "{c} (must be a multiple of the epoch {} above the V2 switch block {switch:?})",
                        self.xdpos.epoch
                    ),
                });
            }
        }
        Ok(())
    }

            /// The key of every fork row, in declaration order.
            pub const FORK_KEYS: &'static [&'static str] = &[$($key),*];

            /// Every `*Block` row of the generated table must be present.
            fn from_table(
                chain_id: u64,
                blocks: &BTreeMap<String, Option<String>>,
                effective: Effective,
                xdpos: XdposConfig,
                genesis: (B256, B256),
            ) -> Result<Self, Error> {
                reject_unmodelled(blocks, &[$($key),*])?;
                Ok(Self {
                    chain_id,
                    $($fork: ForkBlock::from_table(blocks, $key)?,)*
                    effective,
                    xdpos,
                    genesis_hash: genesis.0,
                    genesis_state_root: genesis.1,
                    ethereum_rules: false,
                    eip8151_base_2800_time: None,
                    eip7910: None,
                    fork_schedule: ForkSchedule::default(),
                    trc21_issuer: None,
                    zero_nonce_storage_accounts: Vec::new(),
                    wide_balance_fix: ForkBlock::Never,
                    coinbase_owner_per_tx: ForkBlock::Never,
                    eip7997_factory: None,
                    pq_block: ForkBlock::Never,
                    pq_consensus_block: ForkBlock::Never,
                    pq_tx_block: ForkBlock::Never,
                    pq_fixed_verify_block: ForkBlock::Never,
                    pq_verify_block: ForkBlock::Never,
                    pq_v05_stage1_block: ForkBlock::Never,
                    pq_v05_stage2_block: ForkBlock::Never,
                    pq_v05_stage3_block: ForkBlock::Never,
                    pq_v05_stage4_block: ForkBlock::Never,
                    pq_registry_upgrade_block: ForkBlock::Never,
                    pq_registry_v2_upgrade_block: ForkBlock::Never,
                    pq_verify_extended_block: ForkBlock::Never,
                    pq_v05_deadline1_block: 0,
                    pq_backup_switch_block: ForkBlock::Never,
                    pq_readiness: None,
                    pq_strict_block: ForkBlock::Never,
                    restricted_ecrecover: ForkBlock::Never,
                    set_self_delegate: ForkBlock::Never,
                    receipt_gas_fix: ForkBlock::Never,
                    frame_fee_burn: false,
                    lean_sphincs_160: false,
                    eip8131_time: None,
                    eip3298_time: None,
                    eip7709_time: None,
                    eip8116_time: None,
                    #[cfg(feature = "pq-profiles-lab")]
                    pq_profile: None,
                    pq_policy: None,
                    pq_v05_equivocation_policy: PqEquivocationPolicy::DISABLED,
                })
            }

            /// `(name, activation)` for every fork, in declaration order.
            pub fn fork_rows(&self) -> Vec<(&'static str, ForkBlock)> {
                vec![$((stringify!($fork), self.$fork)),*]
            }
        }
    };
}

chain_spec!(
    homestead = "homesteadBlock",
    eip150 = "eip150Block",
    eip155 = "eip155Block",
    eip158 = "eip158Block",
    byzantium = "byzantiumBlock",
    constantinople = "constantinopleBlock",
    petersburg = "petersburgBlock",
    istanbul = "istanbulBlock",
    berlin = "berlinBlock",
    london = "londonBlock",
    eip1559 = "eip1559Block",
    cancun = "cancunBlock",
    prague = "pragueBlock",
    osaka = "osakaBlock",
    amsterdam = "amsterdamBlock",
    tip_fixed_reward = "tipFixedRewardBlock",
    tip_upgrade_penalty = "tipUpgradePenaltyBlock",
    tip_proportional_reward = "tipProportionalRewardBlock",
    gas2500x = "gas2500xBlock",
    dynamic_gas_limit = "dynamicGasLimitBlock",
    signing_tx_bound = "signingTxBoundBlock",
    validator_order = "validatorOrderBlock",
    parole_dedup = "paroleDedupBlock",
    tip_signing = "tipSigningBlock",
    tip2019 = "tip2019Block",
    tip_randomize = "tipRandomizeBlock",
    tip_increase_masternodes = "tipIncreaseMasternodesBlock",
    denylist = "denylistBlock",
    tip_no_halving_mn_reward = "tipNoHalvingMNRewardBlock",
    tip_xdcx = "tipXDCXBlock",
    tip_xdcx_lending = "tipXDCXLendingBlock",
    tip_xdcx_cancellation_fee = "tipXDCXCancellationFeeBlock",
    tip_trc21_fee = "tipTRC21FeeBlock",
    gas50x = "gas50xBlock",
    tip_xdcx_miner_disable = "tipXDCXMinerDisableBlock",
    tip_xdcx_receiver_disable = "tipXDCXReceiverDisableBlock",
    tip_epoch_halving = "tipEpochHalvingBlock",
    merge = "mergeBlock",
    shanghai = "shanghaiBlock",
);

macro_rules! effective {
    ($($field:ident = $key:literal),* $(,)?) => {
        /// First block at which geth's own predicate holds, found by the
        /// exporter. Differs from the raw row where geth does not read the
        /// row alone: a global TIP constant, or a fallback such as
        /// `IsIstanbul` also firing at `TIPXDCXCancellationFee`.
        #[derive(Debug, Clone, Copy, PartialEq)]
        pub struct Effective {
            $(pub $field: ForkBlock,)*
        }

        impl Effective {
            fn from_table(table: &BTreeMap<String, Option<String>>) -> Result<Self, Error> {
                reject_unmodelled(table, &[$($key),*])?;
                Ok(Self { $($field: ForkBlock::from_table(table, $key)?,)* })
            }

            /// `(key, activation)` for every row, in declaration order.
            pub fn rows(&self) -> Vec<(&'static str, ForkBlock)> {
                vec![$(($key, self.$field)),*]
            }
        }
    };
}

effective!(
    constantinople = "constantinople",
    eip1559 = "eip1559",
    gas50x = "gas50x",
    istanbul = "istanbul",
    petersburg = "petersburg",
    tip2019 = "tip2019",
    tip_no_halving_mn_reward = "tipNoHalvingMNReward",
    tip_randomize = "tipRandomize",
    tip_signing = "tipSigning",
    tip_trc21_fee = "tipTRC21Fee",
    tip_xdcx = "tipXDCX",
    tip_xdcx_cancellation_fee = "tipXDCXCancellationFee",
    tip_xdcx_miner_disable = "tipXDCXMinerDisable",
    tip_xdcx_receiver_disable = "tipXDCXReceiverDisable",
);

/// The quiet window that mainnet and Apothem were qualified with (ADR-010 section 8: mainnet now
/// `2 * 60 * 1.0`), and the window of a chain without a V2 section.
pub const QUIET_WINDOW_QUALIFIED: u64 = 120;

/// Rules that geth derives from the table but not from one row. All are pure
/// functions of the table; see `spec/chainspec/non-parameter-switches.md`.
impl ChainSpec {
    /// ADR-010 section 8: the signer's quiet window in seconds of connected time, a parameter of the
    /// network. `W = 2 * TimeoutPeriod * Base^MaxExponent` of the newest V2 config (the one every
    /// round from here on runs under): a live signer emits a vote or a timeout at least once per
    /// timeout period (geth-XDC `consensus/XDPoS/engines/engine_v2/timeout.go`, G8), so a second
    /// signer on the key is seen inside `W`. Mainnet (50) and Apothem (51) keep at least the
    /// [`QUIET_WINDOW_QUALIFIED`] they were qualified with (Apothem's timeout period is 10 s today,
    /// which gives 20). A chain with no V2 section takes [`QUIET_WINDOW_QUALIFIED`]. Never 0.
    pub fn quiet_window(&self) -> u64 {
        let adr = self
            .xdpos
            .v2
            .as_ref()
            .and_then(|v| v.configs.values().next_back())
            .map(|c| {
                let exp = c
                    .exp_timeout
                    .base
                    .powi(i32::from(c.exp_timeout.max_exponent));
                #[allow(
                    clippy::as_conversions,
                    reason = "f64 to u64 saturates; NaN is 0, refused below"
                )]
                let w = (2.0 * c.timeout_period as f64 * exp).ceil() as u64;
                w
            })
            .filter(|w| *w > 0)
            .unwrap_or(QUIET_WINDOW_QUALIFIED);
        match self.chain_id {
            50 | 51 => adr.max(QUIET_WINDOW_QUALIFIED),
            _ => adr,
        }
    }

    /// Official Ethereum fork order for EEST (`--state.eth`).
    pub fn with_ethereum_rules(mut self) -> Self {
        self.ethereum_rules = true;
        self
    }

    /// geth `IsIstanbul`: the Istanbul row, or `TIPXDCXCancellationFee`.
    pub fn is_istanbul(&self, n: u64) -> bool {
        self.istanbul.is_active(n) || self.effective.tip_xdcx_cancellation_fee.is_active(n)
    }

    /// The DAO fork of an Ethereum chain (geth `DAOForkBlock`, `DAOForkSupport`): its block and
    /// whether the chain supports it. `None` under XDC rules or without `daoForkBlock`.
    pub fn dao_fork(&self) -> Option<(u64, bool)> {
        if !self.ethereum_rules {
            return None;
        }
        let e = self.eip7910.as_ref()?;
        e.block_forks
            .iter()
            .find(|(_, k)| k == "daoForkBlock")
            .map(|(b, _)| (*b, e.dao_fork_support))
    }

    /// geth `IsPetersburg`: `TIPXDCXCancellationFee`, the Petersburg row, or
    /// Constantinople when the Petersburg row is `nil`.
    pub fn is_petersburg(&self, n: u64) -> bool {
        self.effective.tip_xdcx_cancellation_fee.is_active(n)
            || self.petersburg.is_active(n)
            || (self.petersburg == ForkBlock::Never && self.constantinople.is_active(n))
    }

    /// geth `IsTIPXDCXReceiver` (`params/config.go:3477-3480`): the window from `TIPXDCX` up to, not
    /// including, `TIPXDCXReceiverDisable`. XDCx transactions are empty transactions inside it.
    pub fn is_tip_xdcx_receiver(&self, n: u64) -> bool {
        self.effective.tip_xdcx.is_active(n)
            && !self.effective.tip_xdcx_receiver_disable.is_active(n)
    }

    /// geth `IsEIP1559`: the `eip1559` row alone. There is no London fallback.
    pub fn is_eip1559(&self, n: u64) -> bool {
        self.eip1559.is_active(n)
    }

    /// geth `Rules.IsEIP3860` on XDC: Eip1559Block, not Shanghai.
    pub fn is_eip3860(&self, n: u64) -> bool {
        self.is_eip1559(n)
    }

    /// geth `XDCPreEIP2028Calldata`: 68 gas per non-zero calldata byte before
    /// Prague, and on chain 5551 at every height.
    pub fn is_pre_eip2028_calldata(&self, n: u64) -> bool {
        !self.prague.is_active(n) || self.chain_id == 5551
    }

    /// geth `ApplyMulticall3HardFork`: Multicall3 code is installed on Prague
    /// blocks after genesis, except on chain 5551.
    pub fn installs_multicall3(&self, n: u64) -> bool {
        !self.ethereum_rules && n != 0 && self.prague.is_active(n) && self.chain_id != 5551
    }

    /// Timestamp of a Hive/geth `*Time` fork (`eip7910.time_forks`), if present.
    pub fn time_fork(&self, name: &str) -> Option<u64> {
        self.eip7910
            .as_ref()?
            .time_forks
            .iter()
            .find(|(_, n)| n == name)
            .map(|(t, _)| *t)
    }

    /// Shanghai is on at this block number, or at this timestamp under a Hive `shanghaiTime`.
    pub fn is_shanghai_at(&self, n: u64, time: u64) -> bool {
        self.shanghai.is_active(n) || self.time_fork("shanghai").is_some_and(|t| time >= t)
    }

    /// Cancun is on at this block number, or at this timestamp under a Hive `cancunTime`.
    pub fn is_cancun_at(&self, n: u64, time: u64) -> bool {
        self.cancun.is_active(n) || self.time_fork("cancun").is_some_and(|t| time >= t)
    }

    /// Prague is on at this block number, or at this timestamp under a Hive `pragueTime`.
    pub fn is_prague_at(&self, n: u64, time: u64) -> bool {
        self.prague.is_active(n) || self.time_fork("prague").is_some_and(|t| time >= t)
    }

    /// Osaka is on at this block number, or at this timestamp under a Hive `osakaTime`.
    pub fn is_osaka_at(&self, n: u64, time: u64) -> bool {
        self.osaka.is_active(n) || self.time_fork("osaka").is_some_and(|t| time >= t)
    }

    /// Amsterdam is on at this block number, or at this timestamp under a Hive `amsterdamTime`.
    pub fn is_amsterdam_at(&self, n: u64, time: u64) -> bool {
        self.amsterdam.is_active(n) || self.time_fork("amsterdam").is_some_and(|t| time >= t)
    }

    /// The EIP-7997 factory install runs at this block: from Amsterdam unless
    /// [`ChainSpec::eip7997_factory`] moves it.
    pub fn is_eip7997_install_at(&self, n: u64) -> bool {
        self.eip7997_factory.unwrap_or(self.amsterdam).is_active(n)
    }

    /// True on the exact scheduled fork block that upgrades `0x009b` `PQRegistry` v1 runtime code.
    pub fn is_pq_registry_upgrade_block(&self, n: u64) -> bool {
        self.pq_registry_upgrade_block == ForkBlock::At(n)
    }

    /// True on the exact scheduled fork block that upgrades `0x009b` `PQRegistry` v2 runtime code.
    pub fn is_pq_registry_v2_upgrade_block(&self, n: u64) -> bool {
        self.pq_registry_v2_upgrade_block == ForkBlock::At(n)
    }

    /// EIP-8116 is on at `time`: an Ethereum-rules chain whose [`Self::eip8116_time`] has passed.
    /// A genesis file accepts the row only when `amsterdamTime` is set and not later. Never on a
    /// built-in network.
    pub fn is_eip8116_at(&self, time: u64) -> bool {
        self.ethereum_rules && self.eip8116_time.is_some_and(|t| time >= t)
    }

    /// Bogota (frame transactions, EIP-8141 and friends) is on at this timestamp under a Hive `bogotaTime`.
    pub fn is_bogota_at(&self, _n: u64, time: u64) -> bool {
        self.time_fork("bogota").is_some_and(|t| time >= t)
    }

    /// The Bogota fork block: Bogota is on at `time` and was not at the parent's timestamp (EIP-8253 and
    /// the other one-time transitions run in it).
    pub fn is_bogota_fork_block(&self, parent_time: u64, time: u64) -> bool {
        self.is_bogota_at(0, time) && !self.is_bogota_at(0, parent_time)
    }

    /// After the Merge: `mergeBlock`, or an Ethereum-rules block with difficulty 0 (Hive / post-TTD).
    /// Genesis (block 0) is never treated as post-merge by difficulty alone.
    pub fn is_post_merge(&self, n: u64, difficulty: U256) -> bool {
        self.merge.is_active(n) || (self.ethereum_rules && n > 0 && difficulty.is_zero())
    }
}

/// XDPoS consensus parameters (geth `XDPoSConfig`).
#[derive(Debug, Clone, PartialEq)]
pub struct XdposConfig {
    pub period: u64,
    pub epoch: u64,
    pub reward: u64,
    pub reward_checkpoint: u64,
    pub gap: u64,
    /// JSON key is literally `foudationWalletAddr` in geth.
    pub foundation_wallet: Address,
    /// 0 when geth leaves it unset.
    pub max_masternodes_v2: u64,
    pub v2: Option<V2>,
    /// Official XDC-Subnet when `config.XDPoS.networkName` is a non-empty string.
    /// Always false on the built-in networks and on any genesis with chain id 50 or 51.
    pub subnet: bool,
    /// Official `XDPoS.networkName`. Empty when this is not a subnet.
    pub network_name: String,
}

impl XdposConfig {
    /// geth `IsV2`: true when V2 is configured and `number` is above the switch block. The switch
    /// block itself is still V1.
    pub fn is_v2(&self, number: u64) -> bool {
        self.v2.as_ref().is_some_and(|v| number > v.switch_block)
    }

    /// Official subnet epoch switch (`block % Epoch == 0`). Always false when this is
    /// not a subnet, so mainnet and Apothem stay on the V2-round path.
    pub fn is_subnet_epoch_switch(&self, number: u64) -> bool {
        self.subnet && self.epoch != 0 && number.is_multiple_of(self.epoch)
    }

    /// The XDPoS parameters every consensus path divides by or compares with: `epoch > 0`,
    /// `gap <= epoch`, and an epoch-aligned V2 switch block (geth `New` panics otherwise,
    /// `consensus/XDPoS/xdpos.go:502-505`). Run when an XDC genesis or fork table is loaded.
    pub fn validate(&self) -> Result<(), Error> {
        if self.epoch == 0 {
            return Err(Error::invalid("XDPoS.epoch", "0"));
        }
        if self.gap > self.epoch {
            return Err(Error::InvalidValue {
                field: "XDPoS.gap",
                value: format!("{} is larger than the epoch {}", self.gap, self.epoch),
            });
        }
        if let Some(v2) = &self.v2 {
            if v2.switch_block % self.epoch != 0 {
                return Err(Error::InvalidValue {
                    field: "XDPoS.v2.switchBlock",
                    value: format!(
                        "{} is not a multiple of the epoch {}",
                        v2.switch_block, self.epoch
                    ),
                });
            }
        }
        Ok(())
    }
}

/// XDPoS v2 switch and per-round configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct V2 {
    pub switch_block: u64,
    pub switch_epoch: u64,
    /// Keyed by switch round.
    pub configs: BTreeMap<u64, V2Config>,
    /// First block whose V2 proposer seal binds `BlockAccessListHash` (geth `V2.BALSealBlock`, xdc.24,
    /// Hacken F-2026-19601). `None` means never, the default.
    pub bal_seal_block: Option<u64>,
}

impl V2 {
    /// geth `V2.IsBALSeal`: the seal of block `number` binds the block access list hash.
    pub fn is_bal_seal(&self, number: u64) -> bool {
        self.bal_seal_block.is_some_and(|b| number >= b)
    }

    /// The V2 seal digest of `h` under this chain's rule (geth `sealHash`).
    pub fn sig_hash(&self, h: &xone_primitives::Header) -> alloy_primitives::B256 {
        h.v2_sig_hash_with(self.is_bal_seal(h.number))
    }

    /// The creator of V2 block `h` under this chain's seal rule (geth `Author`).
    pub fn signer(
        &self,
        h: &xone_primitives::Header,
    ) -> Result<alloy_primitives::Address, xone_primitives::SealError> {
        h.v2_signer_with(self.is_bal_seal(h.number))
    }

    /// The entry with the highest switch round `<= round`.
    pub fn config_at_round(&self, round: u64) -> Option<&V2Config> {
        self.configs.range(..=round).next_back().map(|(_, c)| c)
    }
}

/// geth `V2Config` without `SwitchRound`: geth leaves that field unset on
/// several entries and selects by map key, so the key is authoritative here.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct V2Config {
    pub mine_period: u64,
    pub timeout_sync_threshold: u64,
    pub timeout_period: u64,
    pub cert_threshold: f64,
    pub max_masternodes: u64,
    pub max_protector_nodes: u64,
    pub max_observer_nodes: u64,
    pub masternode_reward: f64,
    pub protector_reward: f64,
    pub observer_reward: f64,
    pub minimum_miner_block_per_epoch: u64,
    pub limit_penalty_epoch: u64,
    pub minimum_signing_tx: u64,
    pub exp_timeout: ExpTimeoutConfig,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExpTimeoutConfig {
    pub base: f64,
    pub max_exponent: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The switch block is V1; the next block is V2; no V2 config is never V2.
    #[test]
    fn is_v2_is_false_at_the_switch_block_and_true_one_above() {
        for n in Network::ALL {
            let mut x = n.spec().xdpos;
            let sb = x.v2.as_ref().expect("XDC networks have V2").switch_block;
            assert!(!x.is_v2(sb.saturating_sub(1)), "{}", n.name());
            assert!(!x.is_v2(sb), "{}", n.name());
            assert!(x.is_v2(sb + 1), "{}", n.name());
            x.v2 = None;
            assert!(!x.is_v2(sb + 1), "{}", n.name());
        }
    }

    /// A known wide account is outside the genesis alloc (genesis accounts are found there) and
    /// hashes to the key its snap/1 row carries.
    #[test]
    fn the_known_wide_accounts_are_outside_genesis_and_hash_to_their_keys() {
        use alloy_primitives::{b256, keccak256};
        for n in Network::ALL {
            let g = Genesis::from_json(n.genesis_json()).unwrap();
            for a in n.known_wide_accounts() {
                assert!(
                    !g.alloc.contains_key(a),
                    "{} {a} is a genesis account",
                    n.name()
                );
            }
        }
        let [a] = Network::Apothem.known_wide_accounts() else {
            panic!("one Apothem entry")
        };
        assert_eq!(
            keccak256(a),
            b256!("fc192f40f56970af264446a0e2e2f5a6d11a9ba46f3cddc5f45729176cd1b30e")
        );
    }

    /// the ADR-010 window on every built-in network, never 0; mainnet and Apothem keep 120 s.
    #[test]
    fn the_quiet_window_is_the_adr_010_window_of_every_network() {
        let w = |n: Network| n.spec().quiet_window();
        assert_eq!(w(Network::Mainnet), 120);
        assert_eq!(w(Network::Apothem), 120);
        assert_eq!(w(Network::Net2040), 120); // 2 * 60 s
        assert_eq!(w(Network::Devnet), 20); // 2 * 10 s
        assert_eq!(w(Network::Devnet551), 20);
    }

    #[test]
    fn fork_block_semantics() {
        assert!(!ForkBlock::At(10).is_active(9));
        assert!(ForkBlock::At(10).is_active(10));
        assert!(ForkBlock::At(10).is_active(11));
        assert!(ForkBlock::At(0).is_active(0));
        assert!(!ForkBlock::Unscheduled.is_active(0));
        assert!(!ForkBlock::Unscheduled.is_active(u64::MAX));
        assert!(!ForkBlock::Never.is_active(u64::MAX));
    }

    #[test]
    fn custom_genesis_missing_fork_is_a_typed_error() {
        assert_eq!(
            ForkBlock::required("eip1559", Some(5)).unwrap(),
            ForkBlock::At(5)
        );
        assert!(matches!(
            ForkBlock::required("eip1559", None),
            Err(Error::MissingFork("eip1559"))
        ));
    }

    #[test]
    fn config_at_round_picks_highest_switch_round_not_above() {
        let v2 = mainnet().xdpos.v2.unwrap();
        // Timeout periods per mainnet entry: 0:30 2000:600 8000:60 220000:30
        // 460000:20 3200000:10 17579700:60.
        let timeout = |r| v2.config_at_round(r).unwrap().timeout_period;
        assert_eq!(timeout(0), 30);
        assert_eq!(timeout(1999), 30);
        assert_eq!(timeout(2000), 600);
        assert_eq!(timeout(2001), 600);
        assert_eq!(timeout(3_199_999), 20);
        assert_eq!(timeout(3_200_000), 10);
        assert_eq!(timeout(17_579_699), 10);
        assert_eq!(timeout(17_579_700), 60);
        assert_eq!(timeout(u64::MAX), 60);

        // Apothem: masternode cap changes across 27,360,000 and 27,400,500.
        let v2 = apothem().xdpos.v2.unwrap();
        let cap = |r| v2.config_at_round(r).unwrap().max_masternodes;
        assert_eq!(cap(27_359_999), 108);
        assert_eq!(cap(27_360_000), 25);
        assert_eq!(cap(27_360_001), 25);
        assert_eq!(cap(27_400_499), 25);
        assert_eq!(cap(27_400_500), 108);
        assert_eq!(cap(27_400_501), 108);
    }

    /// QNet (5051), the canonical reset config: epoch 900, gap 450, V2 switch at block 900. The round-0
    /// V2 config pays no tier reward (flat 5,000 XDC until block 2700); from round 1800 (block 2700) the
    /// Apothem tiered config applies. Every field is pinned, so a changed fork table fails here.
    #[test]
    fn qnet_keeps_the_round_0_config_at_every_round() {
        let v2 = qnet().xdpos.v2.unwrap();
        let base = V2Config {
            mine_period: 2,
            timeout_sync_threshold: 3,
            timeout_period: 10,
            cert_threshold: 0.667,
            max_masternodes: 108,
            exp_timeout: ExpTimeoutConfig {
                base: 1.0,
                max_exponent: 0,
            },
            ..V2Config::default()
        };
        assert_eq!(v2.switch_block, 900);
        assert_eq!(v2.configs.keys().copied().collect::<Vec<_>>(), [0, 1800]);
        for r in [0, 1, 1799] {
            assert_eq!(v2.config_at_round(r), Some(&base), "round {r}");
        }
        let tiered = V2Config {
            max_protector_nodes: 432,
            max_observer_nodes: 99999,
            masternode_reward: 63.4196,
            protector_reward: 50.7357,
            observer_reward: 25.3678,
            minimum_miner_block_per_epoch: 5,
            limit_penalty_epoch: 5,
            minimum_signing_tx: 30,
            ..base.clone()
        };
        for r in [1800, 1801, 9900, 50_000, u64::MAX] {
            assert_eq!(v2.config_at_round(r), Some(&tiered), "round {r}");
        }
    }

    /// One line per fork so any value change shows up as a diff of
    /// `tests/snapshots/<net>.txt`. Regenerate with `XONE_BLESS=1 cargo test`.
    #[test]
    #[allow(clippy::disallowed_methods)] // test-only snapshot bless switch, never in a shipped path
    fn fork_rows_snapshot() {
        for net in Network::ALL {
            let spec = net.spec();
            let mut got = format!("chain_id = {}\n", spec.chain_id);
            for (name, fork) in spec.fork_rows() {
                let v = match fork {
                    ForkBlock::At(n) => n.to_string(),
                    ForkBlock::Unscheduled => "unscheduled".into(),
                    ForkBlock::Never => "never".into(),
                };
                got += &format!("{name} = {v}\n");
            }
            let path = format!(
                "{}/tests/snapshots/{}.txt",
                env!("CARGO_MANIFEST_DIR"),
                net.name()
            );
            if std::env::var_os("XONE_BLESS").is_some() {
                std::fs::write(&path, &got).unwrap();
            }
            let want = std::fs::read_to_string(&path).unwrap();
            assert_eq!(got, want, "{} fork rows changed", net.name());
        }
    }

    /// XDPoS parameters and every v2 round entry, one file per network, so a
    /// change in `generated/forks.json` shows up as a diff of
    /// `tests/snapshots/<net>.xdpos.txt`. Regenerate with `XONE_BLESS=1 cargo test`.
    #[test]
    #[allow(clippy::disallowed_methods)] // test-only snapshot bless switch, never in a shipped path
    fn xdpos_snapshot() {
        for net in Network::ALL {
            let got = format!("{:#?}\n", net.spec().xdpos);
            let path = format!(
                "{}/tests/snapshots/{}.xdpos.txt",
                env!("CARGO_MANIFEST_DIR"),
                net.name()
            );
            if std::env::var_os("XONE_BLESS").is_some() {
                std::fs::write(&path, &got).unwrap();
            }
            let want = std::fs::read_to_string(&path).unwrap();
            assert_eq!(got, want, "{} xdpos config changed", net.name());
        }
    }

    fn at(f: ForkBlock) -> u64 {
        match f {
            ForkBlock::At(n) => n,
            other => panic!("expected an active fork, got {other:?}"),
        }
    }

    /// `forks.json` with `edit` applied, loaded as `net`.
    fn load_edited(
        net: Network,
        edit: impl FnOnce(&mut serde_json::Value),
    ) -> Result<ChainSpec, Error> {
        let mut v: serde_json::Value =
            serde_json::from_str(include_str!("../generated/forks.json")).unwrap();
        edit(&mut v);
        load(net, &v.to_string())
    }

    /// Gap G2 network constants, applied after the generated table is loaded.
    #[test]
    fn network_constants_fill_gap_g2_on_mainnet_and_apothem() {
        let main = Network::Mainnet.spec();
        assert_eq!(main.tip_increase_masternodes, ForkBlock::At(5_000_000));
        assert_eq!(main.xdpos.max_masternodes_v2, 108);
        let apo = Network::Apothem.spec();
        assert_eq!(apo.tip_increase_masternodes, ForkBlock::At(5_000_000));
        assert_eq!(apo.xdpos.max_masternodes_v2, 15);
        let n = Network::Net2040.spec();
        assert_eq!(n.tip_increase_masternodes, ForkBlock::At(5_400));
    }

    /// The mainnet XDC fork rows must stay in the generated table: a node synced under them
    /// (recorded head 27,307,799) refuses to run if the binary computes `Never` for any, so a
    /// regression that nulls them wedges every mainnet datadir at its next checkpoint.
    #[test]
    fn mainnet_xdc_fork_rows_are_populated() {
        let m = Network::Mainnet.spec();
        assert_eq!(m.gas50x, ForkBlock::At(80_370_000));
        assert_eq!(m.merge, ForkBlock::At(76_321_000));
        assert_eq!(m.shanghai, ForkBlock::At(76_321_000));
        assert_eq!(m.tip2019, ForkBlock::At(1));
        assert_eq!(m.tip_signing, ForkBlock::At(3_000_000));
        assert_eq!(m.tip_randomize, ForkBlock::At(3_464_000));
        assert_eq!(m.tip_xdcx_miner_disable, ForkBlock::At(80_370_000));
        assert_eq!(m.tip_xdcx_receiver_disable, ForkBlock::At(80_370_900));
    }

    #[test]
    fn generated_table_loads_and_matches_genesis() {
        let table: serde_json::Value =
            serde_json::from_str(include_str!("../generated/forks.json")).unwrap();
        assert_eq!(
            table["pin"].as_str().unwrap(),
            include_str!("../../../conformance/PIN").trim()
        );
        for net in Network::ALL {
            let spec = net.try_spec().unwrap();
            let g = net.genesis().unwrap();
            assert_eq!(g.hash(&spec).unwrap(), spec.genesis_hash, "{}", net.name());
            assert_eq!(g.state_root(), spec.genesis_state_root, "{}", net.name());
        }
    }

    #[test]
    fn placeholder_is_unscheduled_and_null_is_never() {
        let edit = |apothem_amsterdam: serde_json::Value| {
            load_edited(Network::Apothem, |v| {
                v["networks"]["apothem"]["blocks"]["amsterdamBlock"] = apothem_amsterdam;
                v["networks"]["apothem"]["blocks"]["pragueBlock"] = serde_json::Value::Null;
            })
            .unwrap()
        };
        let s = edit("99999999999".into());
        assert_eq!(s.amsterdam, ForkBlock::Unscheduled);
        assert!(!s.amsterdam.is_active(u64::MAX));
        assert_eq!(s.prague, ForkBlock::Never);
        assert_eq!(edit("7".into()).amsterdam, ForkBlock::At(7));
        // One above the placeholder is a real (absurd) height, not the sentinel.
        assert_eq!(
            edit("100000000000".into()).amsterdam,
            ForkBlock::At(100_000_000_000)
        );
    }

    #[test]
    fn damaged_table_is_a_typed_error_not_a_default() {
        let drop_key = |net: &'static str, section: &'static str, key: &'static str| {
            load_edited(Network::Mainnet, |v| {
                v["networks"][net][section]
                    .as_object_mut()
                    .unwrap()
                    .remove(key);
            })
        };
        assert!(matches!(
            drop_key("mainnet", "blocks", "eip1559Block"),
            Err(Error::MissingFork("eip1559Block"))
        ));
        assert!(matches!(
            drop_key("mainnet", "effective", "istanbul"),
            Err(Error::MissingFork("istanbul"))
        ));
        assert!(matches!(
            load_edited(Network::Mainnet, |v| {
                v["networks"].as_object_mut().unwrap().remove("mainnet");
            }),
            Err(Error::MissingNetwork("mainnet"))
        ));
        // geth sets a fork this crate has no field for.
        assert!(matches!(
            load_edited(Network::Mainnet, |v| {
                v["networks"]["mainnet"]["blocks"]["definitelyUnknownBlock"] = "5".into();
            }),
            Err(Error::UnmodelledFork(k)) if k == "definitelyUnknownBlock"
        ));
        assert!(matches!(
            load_edited(Network::Mainnet, |v| {
                v["networks"]["mainnet"]["blocks"]["londonBlock"] = "0x10".into();
            }),
            Err(Error::InvalidValue {
                field: "londonBlock",
                ..
            })
        ));
        // A field the exporter adds must not be ignored here.
        assert!(matches!(
            load_edited(Network::Mainnet, |v| {
                v["networks"]["mainnet"]["extra"] = 1.into();
            }),
            Err(Error::Json(_))
        ));
    }

    /// Every block a rule can flip at, on each network, from the table itself.
    fn probe_heights(spec: &ChainSpec) -> Vec<u64> {
        let mut forks: Vec<ForkBlock> = spec.fork_rows().into_iter().map(|(_, f)| f).collect();
        let e = &spec.effective;
        forks.extend([
            e.istanbul,
            e.petersburg,
            e.eip1559,
            e.tip_xdcx_cancellation_fee,
        ]);
        let mut hs: Vec<u64> = forks
            .into_iter()
            .filter_map(|f| match f {
                ForkBlock::At(n) => Some([n.saturating_sub(1), n, n + 1]),
                _ => None,
            })
            .flatten()
            .collect();
        hs.sort_unstable();
        hs.dedup();
        hs
    }

    #[test]
    fn derived_rules_equal_what_geth_exported() {
        for net in Network::ALL {
            let s = net.spec();
            for n in probe_heights(&s) {
                let name = net.name();
                assert_eq!(
                    s.is_istanbul(n),
                    s.effective.istanbul.is_active(n),
                    "{name} istanbul {n}"
                );
                assert_eq!(
                    s.is_petersburg(n),
                    s.effective.petersburg.is_active(n),
                    "{name} petersburg {n}"
                );
                assert_eq!(
                    s.is_eip1559(n),
                    s.effective.eip1559.is_active(n),
                    "{name} eip1559 {n}"
                );
                // Constantinople has no fallback: the row is the rule.
                assert_eq!(
                    s.constantinople.is_active(n),
                    s.effective.constantinople.is_active(n),
                    "{name} constantinople {n}"
                );
            }
        }
    }

    /// `(minus one, exact, plus one)` of `rule` around `boundary`.
    fn edge(rule: impl Fn(u64) -> bool, boundary: u64) -> (bool, bool, bool) {
        (rule(boundary - 1), rule(boundary), rule(boundary + 1))
    }

    #[test]
    fn istanbul_and_petersburg_fire_at_tipxdcx_cancellation_fee() {
        for net in [Network::Mainnet, Network::Apothem] {
            let s = net.spec();
            let b = at(s.effective.tip_xdcx_cancellation_fee);
            // The row is later than the effective block: the fallback is what fires.
            assert!(at(s.istanbul) > b && at(s.petersburg) > b, "{}", net.name());
            assert_eq!(
                edge(|n| s.is_istanbul(n), b),
                (false, true, true),
                "{}",
                net.name()
            );
            assert_eq!(
                edge(|n| s.is_petersburg(n), b),
                (false, true, true),
                "{}",
                net.name()
            );
            // The row itself changes nothing more once the fallback is active.
            let r = at(s.istanbul);
            assert_eq!(
                edge(|n| s.is_istanbul(n), r),
                (true, true, true),
                "{}",
                net.name()
            );
            // Constantinople has no fallback.
            assert_eq!(
                edge(|n| s.constantinople.is_active(n), at(s.constantinople)),
                (false, true, true)
            );
            assert!(!s.constantinople.is_active(b));
        }
    }

    #[test]
    fn eip1559_is_its_own_row_not_london() {
        for net in [Network::Mainnet, Network::Apothem] {
            let s = net.spec();
            let b = at(s.eip1559);
            assert!(at(s.london) < b, "{}", net.name());
            assert_eq!(
                edge(|n| s.is_eip1559(n), b),
                (false, true, true),
                "{}",
                net.name()
            );
            assert_eq!(
                edge(|n| s.is_eip3860(n), b),
                (false, true, true),
                "{}",
                net.name()
            );
            // London alone does not turn the fee market on.
            assert!(!s.is_eip1559(at(s.london)), "{}", net.name());
        }
        // No London fallback when the row is absent.
        let mut s = Network::Apothem.spec();
        s.eip1559 = ForkBlock::Never;
        assert!(!s.is_eip1559(u64::MAX));
    }

    #[test]
    fn calldata_price_exception_for_chain_5551() {
        let s = Network::Apothem.spec();
        assert_eq!(
            edge(|n| s.is_pre_eip2028_calldata(n), at(s.prague)),
            (true, false, false)
        );
        // Mainnet has no Prague yet: 68 gas at every height.
        assert!(Network::Mainnet.spec().is_pre_eip2028_calldata(u64::MAX));
        // Devnet 5551 activates Prague and keeps 68 gas.
        let d = Network::Devnet.spec();
        assert_eq!(
            edge(|n| d.is_pre_eip2028_calldata(n), at(d.prague)),
            (true, true, true)
        );
        let d551 = Network::Devnet551.spec();
        assert!(!d551.is_pre_eip2028_calldata(at(d551.prague)));

        // Multicall3 is installed from Prague on, but never on 5551.
        assert_eq!(
            edge(|n| s.installs_multicall3(n), at(s.prague)),
            (false, true, true)
        );
        assert_eq!(
            edge(|n| d551.installs_multicall3(n), at(d551.prague)),
            (false, true, true)
        );
        assert!(!d.installs_multicall3(at(d.prague)) && !d.installs_multicall3(u64::MAX));
        assert!(!Network::Mainnet.spec().installs_multicall3(u64::MAX));
    }
}
