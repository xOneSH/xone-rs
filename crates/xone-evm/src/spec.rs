//! Which revm `SpecId` and which XDC couplings apply at a block.
//!
//! geth-XDC does not follow Ethereum's fork order: Istanbul rules start at
//! `TIPXDCXCancellationFee`, Berlin, London, Merge and Shanghai are marker forks that only add
//! opcodes, and the EIP-2929/3529/2565/3860 bundle starts at `Eip1559Block`. revm has one
//! `SpecId` per Ethereum fork, so the XDC rules are a `SpecId` plus the [`XdcRules`] below.

use alloy_primitives::{keccak256, B256, U256};
use revm::{
    context::{context_interface::block::BlobExcessGasAndPrice, BlockEnv, CfgEnv},
    primitives::eip4844,
};

/// The fork of the EVM rules in [`XdcRules::spec_id`]: the engine's own name for an Ethereum fork,
/// kept here so a caller that builds or mutates rules need not name the engine.
pub use revm::primitives::hardfork::SpecId;
use xone_chainspec::{ChainSpec, ForkBlock};

use crate::gas;

/// What the BASEFEE opcode returns while the header carries no base fee (London to `Eip1559Block`).
/// geth-XDC `params/xdc_gas.go:48` (`XDCBaseFeeForOpcode`), value `params/protocol_params.go:175`.
pub const BASEFEE_OPCODE_WITHOUT_HEADER_FEE: u64 = 12_500_000_000;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SpecError {
    #[error("fork `{0}` is active at this block and xone-evm has no rules for it")]
    UnsupportedFork(&'static str),
}

/// The XDC couplings at one block. Every field is derived from the chain spec by [`rules`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdcRules {
    pub chain_id: u64,
    /// The revm fork whose instruction table and gas schedule apply.
    pub spec_id: SpecId,
    /// EIP-2929, 3529, 2565, 3860 and 3541 together, from `Eip1559Block` (geth `Rules.IsEIP1559`).
    pub eip1559_bundle: bool,
    /// BASEFEE, PREVRANDAO (0x44) and PUSH0 are live although `spec_id` is below London, because
    /// geth-XDC drives the London, Merge and Shanghai markers from `londonBlock`.
    pub marker_opcodes: bool,
    /// Gas refund cap is `gas_used / max_refund_quotient`: 2 until `Eip1559Block`, then 5.
    pub max_refund_quotient: u64,
    /// Gas per non-zero calldata byte: 68, or 16 from Prague (the devnet that keeps 68 stays at 68).
    pub non_zero_calldata_gas: u64,
    /// STATICCALL touches the callee (zero-value transfer): from the Istanbul rules on XDC, always
    /// under Ethereum rules.
    pub static_call_touch: bool,
    /// A STATICCALL frame is read-only: on XDC only from `TIPXDCXCancellationFee` (canonical
    /// `core/vm/evm.go` `StaticCall`, `readOnly := IsTIPXDCXCancellationFee`) when that row is set,
    /// always when it is absent (XDC-Subnet), always under Ethereum.
    pub static_call_read_only: bool,
    /// MODEXP is priced by EIP-2565.
    pub modexp_eip2565: bool,
    /// The XDCx precompiles 0x1e, 0x28, 0x29 and 0x2a exist.
    pub xdcx_precompiles: bool,
    /// Opcode 0x44 returns `keccak256(block number)` (PREVRANDAO); before, the header difficulty.
    pub prevrandao_is_number_hash: bool,
    /// The header carries a base fee (from `Eip1559Block`).
    pub header_has_basefee: bool,
    /// The transaction fee goes to the coinbase owner (TRC21 routing), not to the coinbase.
    pub fee_to_owner: bool,
    /// A transaction to 0x89 is a sign transaction: no EVM (geth `IsTIPSigning`, `>=`).
    pub sign_tx_route: bool,
    /// A transaction to 0x91 to 0x94 is an empty transaction (geth `IsTIPXDCXReceiver`).
    pub xdcx_empty_route: bool,
    /// Mutant: BALANCE and SELFBALANCE push `U256::MAX` instead of the 256-bit mask.
    pub omit_balance_mask: bool,
    /// Official Ethereum fork order (`--state.eth` / `ChainSpec.ethereum_rules`).
    /// EIP-8037's transaction caps apply only when this is set.
    pub ethereum_rules: bool,
    /// EIP-7840 `baseFeeUpdateFraction` of the blob schedule in force (BPO forks change it).
    /// `None`: the Cancun or Prague constant by `spec_id`.
    pub blob_fee_fraction: Option<u64>,
    /// Bogota (`bogotaTime`): Amsterdam's `spec_id` plus the Bogota EIPs that xone-evm adds on top.
    /// Under XDC rules only from a custom genesis `bogotaTime`; never on a built-in network.
    pub bogota: bool,
    /// The proof-frame family (no signature list, mode 3 is PROOF, claim-only verifier addresses,
    /// `HASCLAIM`). Set with [`XdcRules::hegota0`], once Bogota is on.
    pub proof_frames: bool,
    /// EIP-8141 as `hegota-devnet-0` defines it ([`crate::frame::Profile::Hegota0`]); set from
    /// `hegota0FramesTime` once Bogota is on. Implies `proof_frames`.
    pub hegota0: bool,
    /// Canonical XDPoSChain v3: SELFDESTRUCT moves the whole wide balance
    /// (`ChainSpec::wide_balance_fix`, never on a built-in network).
    pub wide_balance_fix: bool,
    /// XDC rules with Amsterdam active: the access-list entry is priced as geth-XDC does
    /// (SLOTNUM is the block number under all XDC rules, see [`XdcRules::block_env`]).
    /// Never under Ethereum rules.
    pub amsterdam_port: bool,
    /// Devnet only: the PQ transaction type `0x50` (modes 0 and 1) decodes and a type
    /// `0x00`-`0x04` transaction from a `hybrid` account is refused, in an `xone-executor` built
    /// with `pq-devnet`. [`rules`] sets it from the devnet row `ChainSpec::pq_tx_block` under XDC
    /// rules only; no built-in network or shipped genesis schedules that row
    /// (`docs/plans/decisions/3851.md`).
    pub pq_tx: bool,
    /// Devnet only: the fixed-layout verifiers 0x0026 and 0x0114 exist (0x0101 is reserved for generic PQ_VERIFY) and the type `0x50` verify of
    /// ML-DSA-87 and ML-DSA-44 costs [`PqSchemeInfo::fixed_verify_gas`]. [`rules`] sets it from the
    /// devnet row `ChainSpec::pq_fixed_verify_block` under XDC rules, on top of [`Self::pq_tx`]. Off, the
    /// gas is the scheme table's `verify_base_gas` and the addresses are plain accounts.
    pub pq_fixed_verify: bool,
    /// Devnet only: generic `PQ_VERIFY` precompile at 0x0101 (`ChainSpec::pq_verify_block`).
    /// False on every built-in network except QNet (`pq-devnet`).
    pub pq_verify: bool,
    /// Devnet only: extended `0x0101` `PQ_VERIFY` (`0x0009..=0x0015` and 64 KiB input cap),
    /// active from `ChainSpec::pq_verify_extended_block`.
    pub pq_verify_extended: bool,
    /// The account scheme ids of the chain PQ policy (`ChainSpec::pq_policy`), one bit per id; a
    /// type `0x50` naming another id is refused in the pool and in a block, from the policy's
    /// `registration` height ([`pq_account_mask_at`]). `None` without a policy row and below that
    /// height: the scheme table decides. Never set on a built-in network.
    pub pq_account_mask: Option<u64>,
    /// Devnet only (candidate rule P2): a type `0x00`-`0x04` transaction is refused from
    /// every sender, in an `xone-executor` built with `pq-devnet`. [`rules`] never sets it, so no
    /// chain spec row has it (`docs/plans/decisions/4225.md`).
    pub ecdsa_freeze: bool,
    /// Devnet only: EIP-8151 restricted ECRECOVER under XDC rules, from the row
    /// `ChainSpec::restricted_ecrecover` (never on a built-in network). As on Bogota, but the
    /// recovered account is priced with the EIP-2929 cold access (2,600), as XDC has no EIP-8038.
    pub restricted_ecrecover: bool,
    /// Devnet only: EIP-7851 (EIP master `3e077bf4`) under XDC rules, from the row
    /// `ChainSpec::set_self_delegate` (never on a built-in network): `SETSELFDELEGATE` (0xA7)
    /// records `0xef0101 || delegate` for the running account, written when the transaction ends
    /// without failing; an `0xef0101` delegation runs its delegate's code as an `0xef0100` one
    /// does; and a sender holding `0xef0101` is refused on every route (EIP-3607 on the EVM
    /// route, [`crate::special::holds_retired_key`] on the 0x89 sign and 0x91 to 0x94 XDCx
    /// routes). Never under Ethereum rules.
    pub set_self_delegate: bool,
    /// The fee rule of an EIP-8141 frame transaction (`ChainSpec::frame_fee_burn`): Ethereum's (the
    /// base fee burned, the priority fee to the coinbase), always under Ethereum rules; else XDC's,
    /// the whole fee to the coinbase owner as [`crate::fees::credit`] pays every other transaction.
    pub frame_fee_burn: bool,
    /// The leanSPHINCS set of the frame profile (`ChainSpec::lean_sphincs_160`): the 160-bit set
    /// ([`crate::frame::Profile::Hegota0Lean160`]) when true, else devnet-0's.
    pub lean_sphincs_160: bool,
    /// Devnet only: the EIP-8151 ECRECOVER base is 2,800 (`ChainSpec::eip8151_base_2800_time`,
    /// Ethereum rules with Bogota active; ethereum/EIPs#12854): 5,900 with a cold recovered account
    /// and 3,000 with a warm one. Without it Bogota charges the 3,000 base `hegota-devnet-0` runs.
    /// Never on a built-in network or under XDC rules.
    pub eip8151_base_2800: bool,
    /// Devnet only: EIP-8131 (`ChainSpec::eip8131_time`, Ethereum rules with Amsterdam active).
    /// The calldata floor also counts 133 bytes per EIP-7702 authorization and 32 per blob
    /// versioned hash at 64 gas a byte ([`crate::gas::eip8131_floor_extra`]); intrinsic gas is
    /// unchanged. Frame transactions keep their own floor. Never on a built-in network.
    pub eip8131: bool,
    /// Devnet only: EIP-3298 (`ChainSpec::eip3298_time`, Ethereum rules with Amsterdam active). The
    /// SSTORE storage-clear refund and its reversal are gone (`gas::gas_params` prices
    /// `sstore_clearing_slot_refund` at 0) and the refund cap is removed: [`Self::max_refund_quotient`]
    /// is 1, so the cap is the whole gas used before refunds, which the only refund left (the
    /// EIP-8038 `STORAGE_WRITE` reversal, never more than the writes already paid) cannot exceed.
    /// The frame transaction settlement applies the counter without a cap. Never on a built-in
    /// network.
    pub eip3298: bool,
    /// Devnet only: EIP-7709 (`ChainSpec::eip7709_time`, Ethereum rules with Prague active). BLOCKHASH
    /// reads slot `arg % 8191` of the EIP-2935 history contract at SLOAD prices and leaves the account
    /// cold ([`crate::eip7709`]). Never on a built-in network.
    pub eip7709: bool,
    /// Devnet only: EIP-8116 (`ChainSpec::eip8116_time`, Ethereum rules with Amsterdam active).
    /// The receipt gas field is that transaction's gas, not the running sum, and a JSON-RPC
    /// `logIndex` is the index in the receipt. Never on a built-in network.
    pub eip8116: bool,
}

fn active_after(f: ForkBlock, n: u64) -> bool {
    matches!(f, ForkBlock::At(at) if n > at)
}

/// The frame-transaction [`crate::frame::Profile`] a block is decoded under:
/// [`crate::frame::Profile::Hegota0`], or [`crate::frame::Profile::Hegota0Lean160`] on a genesis that
/// selects the 160-bit leanSPHINCS set ([`xone_chainspec::LEAN_SPHINCS_SET_KEY`]). Whether a type-6
/// transaction is allowed at all is a rule of the caller (Bogota), not a profile.
pub fn frame_profile(spec: &ChainSpec, _n: u64, _time: u64) -> crate::frame::Profile {
    profile_of(spec.lean_sphincs_160)
}

fn profile_of(lean_sphincs_160: bool) -> crate::frame::Profile {
    if lean_sphincs_160 {
        crate::frame::Profile::Hegota0Lean160
    } else {
        crate::frame::Profile::Hegota0
    }
}

impl XdcRules {
    /// The frame-transaction [`crate::frame::Profile`] these rules decode and execute.
    pub fn frame_profile(&self) -> crate::frame::Profile {
        profile_of(self.lean_sphincs_160)
    }

    /// Whether a type `0x50` may name scheme `id` under the chain PQ policy
    /// ([`Self::pq_account_mask`]); every id without a policy row.
    pub fn pq_account_allowed(&self, id: u16) -> bool {
        self.pq_account_mask
            .is_none_or(|m| id < 64 && m >> id & 1 == 1)
    }
}

/// The account scheme mask of the chain PQ policy ([`XdcRules::pq_account_mask`]) for a block at `n`:
/// the row applies from its `registration` height, the height the datadir records it from, and
/// not before it. `None` without a row and below that height.
pub fn pq_account_mask_at(spec: &ChainSpec, n: u64) -> Option<u64> {
    spec.pq_policy()
        .filter(|p| n >= p.activation.registration)
        .map(xone_chainspec::PqPolicy::account_mask)
}

/// Whether a block at `n` has the PQ transaction rules ([`XdcRules::pq_tx`]): XDC rules from the
/// devnet row `pqTxBlock`. Block decoding reads it here as well as through [`rules`].
pub fn pq_tx_at(spec: &ChainSpec, n: u64) -> bool {
    !spec.ethereum_rules && spec.pq_tx_block.is_active(n)
}

/// Whether a block at `n` has the fixed-layout verifiers and the measured verify gas
/// ([`XdcRules::pq_fixed_verify`]): the devnet row `pqFixedVerifyBlock` under XDC rules
/// (independent of `pqTxBlock`, so 0x0026 and 0x0114 can activate without Type 0x50).
pub fn pq_fixed_verify_at(spec: &ChainSpec, n: u64) -> bool {
    !spec.ethereum_rules && spec.pq_fixed_verify_block.is_active(n)
}

/// Devnet-only generic `PQ_VERIFY` precompile at 0x0101 ([`XdcRules::pq_verify`]).
pub fn pq_verify_at(spec: &ChainSpec, n: u64) -> bool {
    !spec.ethereum_rules && spec.pq_verify_block.is_active(n)
}

/// Devnet-only extended `0x0101` `PQ_VERIFY` ([`XdcRules::pq_verify_extended`]).
pub fn pq_verify_extended_at(spec: &ChainSpec, n: u64) -> bool {
    !spec.ethereum_rules && spec.pq_verify_extended_block.is_active(n)
}

/// geth `Rules` plus `core/vm/evm.go:182-226` (instruction set choice), per block number.
pub fn rules(spec: &ChainSpec, n: u64) -> Result<XdcRules, SpecError> {
    rules_at(spec, n, 0, U256::ONE)
}

/// As [`rules`], with the block timestamp and difficulty so Ethereum `*Time` forks and the
/// Merge (difficulty 0) are visible. The XDC path ignores `time` and `difficulty`.
pub fn rules_at(
    spec: &ChainSpec,
    n: u64,
    time: u64,
    difficulty: alloy_primitives::U256,
) -> Result<XdcRules, SpecError> {
    if spec.ethereum_rules {
        return Ok(ethereum_rules(spec, n, time, difficulty));
    }
    let _ = difficulty;
    // a custom XDC devnet genesis with `bogotaTime`: EIP-8141 frame transactions and the
    // rest of Bogota as on Ethereum; no built-in XDC network sets it
    let bogota = spec.is_bogota_at(n, time);
    let bundle = spec.is_eip1559(n);
    let marker_era = spec.berlin.is_active(n) || spec.london.is_active(n);
    // geth `core/vm/evm.go:172-180`: Amsterdam, Osaka and Prague each have their own instruction set.
    let spec_id = if spec.amsterdam.is_active(n) {
        SpecId::AMSTERDAM
    } else if spec.osaka.is_active(n) {
        SpecId::OSAKA
    } else if spec.prague.is_active(n) {
        SpecId::PRAGUE
    } else if spec.cancun.is_active(n) {
        SpecId::CANCUN
    } else if bundle {
        SpecId::SHANGHAI
    } else if spec.is_istanbul(n) || marker_era {
        SpecId::ISTANBUL
    } else if spec.is_petersburg(n) || spec.constantinople.is_active(n) {
        SpecId::PETERSBURG
    } else if spec.byzantium.is_active(n) {
        SpecId::BYZANTIUM
    } else if spec.eip158.is_active(n) {
        SpecId::SPURIOUS_DRAGON
    } else if spec.eip150.is_active(n) {
        SpecId::TANGERINE
    } else if spec.homestead.is_active(n) {
        SpecId::HOMESTEAD
    } else {
        SpecId::FRONTIER
    };
    let london = spec.london.is_active(n);
    // geth `activePrecompiledContracts` (`core/vm/contracts.go:240-285`, `contracts_xdc.go:92-105`):
    // none in the XDC Cancun, Prague or Osaka sets, each checked on its own row (the pin does not order
    // those block rows); none in the EIP-1559 Berlin set; otherwise the Byzantium and Istanbul sets
    // (Istanbul includes `TIPXDCXCancellationFee`) hold them until `TIPXDCXMinerDisable`.
    let xdcx = if spec.osaka.is_active(n) || spec.prague.is_active(n) || spec.cancun.is_active(n) {
        false
    } else if spec.berlin.is_active(n) {
        !bundle && !spec.effective.tip_xdcx_miner_disable.is_active(n)
    } else {
        (spec.is_istanbul(n) || spec.byzantium.is_active(n))
            && !spec.effective.tip_xdcx_miner_disable.is_active(n)
    };
    Ok(XdcRules {
        chain_id: spec.chain_id,
        spec_id,
        eip1559_bundle: bundle,
        marker_opcodes: london && spec_id < SpecId::LONDON,
        max_refund_quotient: if bundle { 5 } else { 2 },
        non_zero_calldata_gas: if spec.is_pre_eip2028_calldata(n) {
            68
        } else {
            16
        },
        static_call_touch: spec.is_istanbul(n),
        // writable only below a set row: a nil row (official XDC-Subnet genesis, whose client has
        // the fork at 0) and the geth-XDC pin both keep STATICCALL read-only
        static_call_read_only: !matches!(
            spec.effective.tip_xdcx_cancellation_fee,
            ForkBlock::At(f) if n < f
        ),
        modexp_eip2565: (bundle && spec.berlin.is_active(n)) || spec.cancun.is_active(n),
        xdcx_precompiles: xdcx,
        prevrandao_is_number_hash: london,
        header_has_basefee: bundle,
        fee_to_owner: active_after(spec.effective.tip_trc21_fee, n),
        sign_tx_route: spec.effective.tip_signing.is_active(n),
        xdcx_empty_route: spec.is_tip_xdcx_receiver(n),
        omit_balance_mask: false,
        ethereum_rules: false,
        blob_fee_fraction: None,
        bogota,
        // an Ethereum-rules devnet row; xone-chainspec refuses it on an XDC genesis
        eip8151_base_2800: false,
        proof_frames: bogota,
        hegota0: bogota,
        wide_balance_fix: spec.wide_balance_fix.is_active(n),
        amsterdam_port: spec.amsterdam.is_active(n),
        pq_tx: pq_tx_at(spec, n),
        pq_fixed_verify: pq_fixed_verify_at(spec, n),
        pq_verify: pq_verify_at(spec, n),
        pq_verify_extended: pq_verify_extended_at(spec, n),
        pq_account_mask: pq_account_mask_at(spec, n),
        ecdsa_freeze: false,
        restricted_ecrecover: spec.restricted_ecrecover.is_active(n),
        // Bogota's CALL runs the frame rules through the EIP-7851 wrappers (`handler.rs`)
        set_self_delegate: spec.set_self_delegate.is_active(n) || bogota,
        frame_fee_burn: spec.frame_fee_burn,
        lean_sphincs_160: spec.lean_sphincs_160,
        // an Ethereum-rules devnet row; xone-chainspec refuses it on an XDC genesis
        eip8131: false,
        // an Ethereum-rules devnet row; xone-chainspec refuses it on an XDC genesis
        eip3298: false,
        // an Ethereum-rules devnet row; xone-chainspec refuses it on an XDC genesis
        eip7709: false,
        eip8116: false,
    })
}

/// Ethereum fork order for official EEST fixtures: EIP-2028 (16 gas calldata) from
/// Istanbul, EIP-2929 from Berlin, EIP-3529 / 1559 from London, PREVRANDAO from
/// Paris (`mergeBlock`), no XDCx precompiles or XDC TIP routes.
fn ethereum_rules(spec: &ChainSpec, n: u64, time: u64, difficulty: U256) -> XdcRules {
    let spec_id = if spec.is_amsterdam_at(n, time) {
        SpecId::AMSTERDAM
    } else if spec.is_osaka_at(n, time) {
        SpecId::OSAKA
    } else if spec.is_prague_at(n, time) {
        SpecId::PRAGUE
    } else if spec.is_cancun_at(n, time) {
        SpecId::CANCUN
    } else if spec.is_shanghai_at(n, time) {
        SpecId::SHANGHAI
    } else if spec.is_post_merge(n, difficulty) {
        SpecId::MERGE
    } else if spec.london.is_active(n) {
        SpecId::LONDON
    } else if spec.berlin.is_active(n) {
        SpecId::BERLIN
    } else if spec.istanbul.is_active(n) {
        SpecId::ISTANBUL
    } else if spec.petersburg.is_active(n) || spec.constantinople.is_active(n) {
        SpecId::PETERSBURG
    } else if spec.byzantium.is_active(n) {
        SpecId::BYZANTIUM
    } else if spec.eip158.is_active(n) {
        SpecId::SPURIOUS_DRAGON
    } else if spec.eip150.is_active(n) {
        SpecId::TANGERINE
    } else if spec.homestead.is_active(n) {
        SpecId::HOMESTEAD
    } else {
        SpecId::FRONTIER
    };
    let eip3298 = eip3298_at(spec, spec_id, time);
    XdcRules {
        chain_id: spec.chain_id,
        spec_id,
        eip1559_bundle: spec.berlin.is_active(n),
        marker_opcodes: false,
        max_refund_quotient: if eip3298 {
            1
        } else if spec.london.is_active(n) {
            5
        } else {
            2
        },
        non_zero_calldata_gas: if spec.istanbul.is_active(n) { 16 } else { 68 },
        // upstream geth `StaticCall` touches the callee unconditionally (`AddBalance(addr, 0)`),
        // so EIP-161 deletes an empty callee from Byzantium on; only geth-XDC waits for Istanbul.
        static_call_touch: true,
        static_call_read_only: true,
        modexp_eip2565: spec.berlin.is_active(n),
        xdcx_precompiles: false,
        prevrandao_is_number_hash: false,
        header_has_basefee: spec.london.is_active(n),
        eip8151_base_2800: spec.ethereum_rules
            && spec.is_bogota_at(n, time)
            && spec.eip8151_base_2800_time.is_some_and(|t| time >= t),
        fee_to_owner: false,
        sign_tx_route: false,
        xdcx_empty_route: false,
        omit_balance_mask: false,
        ethereum_rules: true,
        blob_fee_fraction: spec
            .eip7910
            .as_ref()
            .and_then(|i| xone_chainspec::eip7910::active_blob_schedule(i, time))
            .map(|s| s.base_fee_update_fraction),
        bogota: spec.is_bogota_at(n, time),
        proof_frames: spec.is_bogota_at(n, time),
        hegota0: spec.is_bogota_at(n, time),
        wide_balance_fix: false,
        amsterdam_port: false,
        pq_tx: false,
        pq_fixed_verify: false,
        pq_verify: false,
        pq_verify_extended: false,
        pq_account_mask: None,
        ecdsa_freeze: false,
        restricted_ecrecover: false,
        // EIP-7851: Bogota's 0xA7 is SETSELFDELEGATE (EELS 58942c65 `bogota/vm/instructions`)
        set_self_delegate: spec.is_bogota_at(n, time),
        frame_fee_burn: true,
        lean_sphincs_160: spec.lean_sphincs_160,
        eip8131: spec.ethereum_rules
            && spec_id >= SpecId::AMSTERDAM
            && spec.eip8131_time.is_some_and(|t| time >= t),
        eip3298,
        eip7709: spec.ethereum_rules
            && spec_id >= SpecId::PRAGUE
            && spec.eip7709_time.is_some_and(|t| time >= t),
        eip8116: spec.is_eip8116_at(time),
    }
}

/// Whether EIP-3298 applies ([`XdcRules::eip3298`]): the devnet row `eip3298Time` has passed and
/// the rules are Amsterdam or later (EIP-2780, 7778, 8037 and 8038, which it changes).
fn eip3298_at(spec: &ChainSpec, spec_id: SpecId, time: u64) -> bool {
    spec.ethereum_rules
        && spec_id >= SpecId::AMSTERDAM
        && spec.eip3298_time.is_some_and(|t| time >= t)
}

/// `keccak256` of the block number as a minimal big-endian integer. geth `core/evm.go:68-73`.
pub fn prevrandao(number: u64) -> B256 {
    let b = number.to_be_bytes();
    let skip = b.iter().take_while(|x| **x == 0).count();
    keccak256(&b[skip..])
}

/// The block fields geth feeds to the EVM, before the XDC couplings are applied.
#[derive(Debug, Clone, Default)]
pub struct XdcBlock {
    pub number: u64,
    pub timestamp: u64,
    pub beneficiary: alloy_primitives::Address,
    pub gas_limit: u64,
    pub difficulty: alloy_primitives::U256,
    /// The header's `baseFeePerGas`, if it has one.
    pub base_fee: Option<u64>,
    /// Header mixHash / `currentRandom`. Used when `prevrandao_is_number_hash` is false.
    pub prevrandao: Option<alloy_primitives::B256>,
    /// `excessBlobGas` for the Cancun blob base fee. `None` means 0.
    pub excess_blob_gas: Option<u64>,
    /// When set, the EVM blob gas price (BLOBBASEFEE and blob-fee charging).
    /// geth `BlockOverrides.BlobBaseFee` applies this without changing `excessBlobGas`.
    pub blob_base_fee: Option<u128>,
    /// EIP-7843 SLOTNUM (Amsterdam) under Ethereum rules. `0` when the header has no slot number.
    /// XDC rules ignore it and use the block number (geth-XDC ADR-0006, `core/evm.go`
    /// `NewEVMBlockContext`).
    pub slot_num: u64,
}

impl XdcRules {
    /// revm `BlockEnv`: PREVRANDAO and BASEFEE as geth-XDC reports them.
    pub fn block_env(&self, b: &XdcBlock) -> BlockEnv {
        let basefee = match b.base_fee {
            Some(f) if self.header_has_basefee => f,
            _ if self.marker_opcodes => BASEFEE_OPCODE_WITHOUT_HEADER_FEE,
            _ => 0,
        };
        let mut env = BlockEnv {
            number: alloy_primitives::U256::from(b.number),
            beneficiary: b.beneficiary,
            timestamp: alloy_primitives::U256::from(b.timestamp),
            gas_limit: b.gas_limit,
            basefee,
            difficulty: b.difficulty,
            prevrandao: if self.prevrandao_is_number_hash {
                Some(prevrandao(b.number))
            } else {
                b.prevrandao
            },
            blob_excess_gas_and_price: None,
            // geth-XDC ADR-0006: one block per slot, no header field. Only the SLOTNUM opcode
            // reads this, and it exists only from the Amsterdam row (unscheduled on XDC mainnet
            // and Apothem).
            slot_num: if self.ethereum_rules {
                b.slot_num
            } else {
                b.number
            },
        };
        if self.spec_id >= SpecId::CANCUN {
            // XDC has no blobs and geth never sets a blob base fee; Ethereum fixtures supply
            // `currentExcessBlobGas`. revm wants a blob base fee from Cancun on.
            // Hive / official Ethereum: Cancun uses 3338477, Prague 5007716.
            let fraction = if let Some(f) = self.blob_fee_fraction {
                f
            } else if self.spec_id >= SpecId::PRAGUE {
                eip4844::BLOB_BASE_FEE_UPDATE_FRACTION_PRAGUE
            } else {
                eip4844::BLOB_BASE_FEE_UPDATE_FRACTION_CANCUN
            };
            let excess = b.excess_blob_gas.unwrap_or(0);
            env.blob_excess_gas_and_price = Some(BlobExcessGasAndPrice {
                excess_blob_gas: excess,
                blob_gasprice: fake_exponential(1, excess, fraction),
            });
            if let Some(price) = b.blob_base_fee {
                if let Some(blob) = env.blob_excess_gas_and_price.as_mut() {
                    blob.blob_gasprice = price;
                }
            }
        }
        env
    }

    /// revm `CfgEnv` for this block.
    pub fn cfg(&self) -> CfgEnv {
        let mut cfg = CfgEnv::new_with_spec(self.spec_id);
        cfg.chain_id = self.chain_id;
        cfg.set_gas_params(gas::gas_params(self));
        // Ethereum blob txs only: XDC never admits type-3, so the cap is unused there.
        if let Some(n) = max_blobs_per_tx(self.spec_id) {
            cfg.set_max_blobs_per_tx(n);
        }
        cfg
    }
}

/// Per-tx blob cap under Ethereum rules: Cancun 6, Prague 9, Osaka+ (EIP-7594) 6.
pub fn max_blobs_per_tx(spec_id: SpecId) -> Option<u64> {
    if spec_id.is_enabled_in(SpecId::OSAKA) {
        Some(6)
    } else if spec_id.is_enabled_in(SpecId::PRAGUE) {
        Some(eip4844::MAX_BLOB_NUMBER_PER_BLOCK_PRAGUE)
    } else if spec_id.is_enabled_in(SpecId::CANCUN) {
        Some(eip4844::MAX_BLOB_NUMBER_PER_BLOCK_CANCUN)
    } else {
        None
    }
}

/// EIP-4844 `fake_exponential(factor, numerator, denominator)` without overflow: a term that
/// leaves U256, or a result above u128, gives `u128::MAX` (no blob transaction can pay it).
/// revm's version wraps in a release build, so a header with a huge `excess_blob_gas` looped for
/// ever before the header check could refuse it.
pub fn fake_exponential(factor: u64, numerator: u64, denominator: u64) -> u128 {
    if denominator == 0 {
        return u128::from(factor);
    }
    let (num, den) = (U256::from(numerator), U256::from(denominator));
    let (mut output, mut i) = (U256::ZERO, U256::from(1u8));
    let mut accum = U256::from(factor) * den;
    while !accum.is_zero() {
        let (Some(o), Some(next)) = (output.checked_add(accum), accum.checked_mul(num)) else {
            return u128::MAX;
        };
        output = o;
        accum = next / (den * i);
        i += U256::from(1u8);
    }
    u128::try_from(output / den).unwrap_or(u128::MAX)
}

#[cfg(test)]
mod ethereum_rules_tests {
    /// the bounded `fake_exponential` equals revm's on every real excess, and a huge excess
    /// (the EEST `invalid_negative_excess_blob_gas` header) returns at once instead of looping.
    #[test]
    fn blob_price_is_revm_s_and_a_huge_excess_ends() {
        use revm::context::context_interface::block::calc_blob_gasprice;
        for f in [
            eip4844::BLOB_BASE_FEE_UPDATE_FRACTION_CANCUN,
            eip4844::BLOB_BASE_FEE_UPDATE_FRACTION_PRAGUE,
        ] {
            for excess in [0u64, 1, 131_072, 10_000_000, 39_321_600, 100_000_000] {
                assert_eq!(
                    fake_exponential(1, excess, f),
                    calc_blob_gasprice(excess, f),
                    "{excess}"
                );
            }
            let t = std::time::Instant::now();
            for excess in [u64::MAX, u64::MAX - 131_071, 1 << 40, 1_000_000_000] {
                assert_eq!(fake_exponential(1, excess, f), u128::MAX, "{excess}");
            }
            assert!(t.elapsed().as_secs() < 1);
        }
    }

    use super::*;
    use revm::primitives::hardfork::SpecId;
    use xone_chainspec::ForkBlock;

    fn eth_at(istanbul: bool, berlin: bool, london: bool, merge: bool) -> XdcRules {
        let mut s = xone_chainspec::mainnet().with_ethereum_rules();
        s.istanbul = if istanbul {
            ForkBlock::At(0)
        } else {
            ForkBlock::Never
        };
        s.berlin = if berlin {
            ForkBlock::At(0)
        } else {
            ForkBlock::Never
        };
        s.london = if london {
            ForkBlock::At(0)
        } else {
            ForkBlock::Never
        };
        s.eip1559 = if london {
            ForkBlock::At(0)
        } else {
            ForkBlock::Never
        };
        s.merge = if merge {
            ForkBlock::At(0)
        } else {
            ForkBlock::Never
        };
        s.shanghai = ForkBlock::Never;
        s.cancun = ForkBlock::Never;
        s.prague = ForkBlock::Never;
        s.osaka = ForkBlock::Never;
        s.amsterdam = ForkBlock::Never;
        rules(&s, 0).unwrap()
    }

    #[test]
    fn istanbul_uses_eip2028_calldata_and_not_basefee() {
        let r = eth_at(true, false, false, false);
        assert_eq!(r.spec_id, SpecId::ISTANBUL);
        assert_eq!(r.non_zero_calldata_gas, 16);
        assert!(!r.header_has_basefee);
        assert!(!r.xdcx_precompiles);
        assert_eq!(r.max_refund_quotient, 2);
    }

    #[test]
    fn berlin_is_eip2929_and_london_is_1559() {
        let r = eth_at(true, true, false, false);
        assert_eq!(r.spec_id, SpecId::BERLIN);
        let r = eth_at(true, true, true, false);
        assert_eq!(r.spec_id, SpecId::LONDON);
        assert!(r.header_has_basefee);
        assert_eq!(r.max_refund_quotient, 5);
    }

    #[test]
    fn the_eip8131_row_adds_authorizations_and_blob_hashes_to_the_floor() {
        let genesis = |extra: &str| {
            format!(
                r#"{{"config":{{"chainId":1337,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
                "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
                "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
                "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
                "osakaTime":0,"amsterdamTime":10{extra}}},
                "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
                "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
                "baseFeePerGas":"0x7"}}"#,
                z = "0".repeat(64),
                a = "0".repeat(40),
            )
        };
        let spec =
            xone_chainspec::ChainSpec::from_genesis_json(&genesis(r#","eip8131Time":20"#)).unwrap();
        let plain = xone_chainspec::ChainSpec::from_genesis_json(&genesis("")).unwrap();
        let before = rules_at(&spec, 1, 15, U256::ZERO).unwrap();
        let on = rules_at(&spec, 1, 20, U256::ZERO).unwrap();
        assert!(!before.eip8131 && on.eip8131);
        assert_eq!(gas::eip8131_floor_extra(&before, 3, 2), 0);
        // EIP-8131: 64 * (133 * authorizations + 32 * blob versioned hashes)
        assert_eq!(gas::eip8131_floor_extra(&on, 3, 2), 64 * (133 * 3 + 32 * 2));
        assert_eq!(gas::eip8131_floor_extra(&on, 0, 0), 0);
        // the spec formula, term by term, against the tables: base + 64 * every content byte
        let data = [0u8, 1, 0, 0xff, 7, 0, 0, 0x80, 0, 9];
        let info = gas::eip2780(&on, U256::ZERO, false);
        let (_, floor) = gas::IntrinsicTables::new(&on).of_auth(&data, false, 1, 2, 3, 2, info);
        let (_, bare) = gas::IntrinsicTables::new(&on).of_auth(&[], false, 0, 0, 0, 0, info);
        let content = 10 + 20 + 2 * 32 + 3 * 133 + 2 * 32; // 10 calldata bytes
        assert_eq!(floor, bare + 64 * content);
        // without the row the same transaction has no authorization or blob term
        let (_, off) = gas::IntrinsicTables::new(&before).of_auth(&data, false, 1, 2, 3, 2, info);
        assert_eq!(floor - off, 64 * (3 * 133 + 2 * 32));
        // a chain without the row never has it; XDC rules never have it
        assert!(!rules_at(&plain, 1, 1_000, U256::ZERO).unwrap().eip8131);
        let apothem = xone_chainspec::Network::Apothem.spec();
        assert!(!rules(&apothem, 10).unwrap().eip8131);
    }

    #[test]
    fn the_eip3298_row_drops_the_clear_refund_and_the_cap() {
        let genesis = |extra: &str| {
            format!(
                r#"{{"config":{{"chainId":1337,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
                "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
                "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
                "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
                "osakaTime":0,"amsterdamTime":10{extra}}},
                "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
                "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
                "baseFeePerGas":"0x7"}}"#,
                z = "0".repeat(64),
                a = "0".repeat(40),
            )
        };
        let spec =
            xone_chainspec::ChainSpec::from_genesis_json(&genesis(r#","eip3298Time":20"#)).unwrap();
        let plain = xone_chainspec::ChainSpec::from_genesis_json(&genesis("")).unwrap();
        let clear = |r: &XdcRules| gas::gas_params(r).sstore_clearing_slot_refund();
        // Amsterdam before the row: the EIP-8038 schedule and the EIP-3529 cap
        let before = rules_at(&spec, 1, 15, U256::ZERO).unwrap();
        assert!(!before.eip3298);
        assert_eq!((before.max_refund_quotient, clear(&before)), (5, 11_616));
        // from the row: no clear refund, and a quotient of 1 (the cap is all gas used)
        let on = rules_at(&spec, 1, 20, U256::ZERO).unwrap();
        assert!(on.eip3298);
        assert_eq!((on.max_refund_quotient, clear(&on)), (1, 0));
        // the other refund rows stay (the EIP-8038 STORAGE_WRITE reversal)
        let p = gas::gas_params(&on);
        assert_eq!(
            p.sstore_reset_refund(),
            gas::gas_params(&before).sstore_reset_refund()
        );
        assert_eq!(
            p.sstore_set_refund(),
            gas::gas_params(&before).sstore_set_refund()
        );
        // a chain without the row never has it
        assert!(!rules_at(&plain, 1, 1_000, U256::ZERO).unwrap().eip3298);
        // XDC rules never have it
        let apothem = xone_chainspec::Network::Apothem.spec();
        assert!(!rules(&apothem, 10).unwrap().eip3298);
    }

    #[test]
    fn bogota_runs_the_hegota0_frame_profile() {
        let genesis = |extra: &str| {
            format!(
                r#"{{"config":{{"chainId":1,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
                "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
                "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
                "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
                "osakaTime":0,"amsterdamTime":0,"bogotaTime":0{extra}}},
                "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
                "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
                "baseFeePerGas":"0x7"}}"#,
                z = "0".repeat(64),
                a = "0".repeat(40),
            )
        };
        let bogota = xone_chainspec::ChainSpec::from_genesis_json(&genesis("")).unwrap();
        let r = rules_at(&bogota, 1, 10, U256::ZERO).unwrap();
        // an Ethereum-rules chain at the Bogota fork runs EIP-8141 as hegota-devnet-0 defines it
        use crate::frame::Profile;
        assert!(r.bogota && r.hegota0 && r.proof_frames);
        assert_eq!(r.frame_profile(), Profile::Hegota0);
        assert_eq!(frame_profile(&bogota, 1, 10), Profile::Hegota0);
        // the 160-bit leanSPHINCS set is a genesis choice; the address table does not change
        let next = xone_chainspec::ChainSpec::from_genesis_json(&genesis(
            r#","xoneLeanSphincsSet":"160""#,
        ))
        .unwrap();
        let r = rules_at(&next, 1, 10, U256::ZERO).unwrap();
        assert_eq!(r.frame_profile(), Profile::Hegota0Lean160);
        assert_eq!(frame_profile(&next, 1, 10), Profile::Hegota0Lean160);
        assert_eq!(Profile::Hegota0Lean160.lean_sphincs().signature_len, 6_772);
        assert_eq!(Profile::Hegota0.lean_sphincs().signature_len, 5_646);
        let same = xone_chainspec::ChainSpec::from_genesis_json(&genesis(
            r#","xoneLeanSphincsSet":"144""#,
        ))
        .unwrap();
        assert_eq!(frame_profile(&same, 1, 10), Profile::Hegota0);
        for bad in [
            r#","xoneLeanSphincsSet":"192""#,
            r#","xoneLeanSphincsSet":160"#,
        ] {
            assert!(
                xone_chainspec::ChainSpec::from_genesis_json(&genesis(bad)).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn hoodi_bpo_forks_set_the_blob_fee_fraction() {
        let hoodi = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
        let at = |t| {
            rules_at(&hoodi, 1, t, U256::ZERO)
                .unwrap()
                .blob_fee_fraction
        };
        assert_eq!(at(1_742_999_832), Some(5_007_716)); // Prague
        assert_eq!(at(1_762_365_720), Some(8_346_193)); // BPO1
        assert_eq!(at(1_762_955_544), Some(11_684_671)); // BPO2
    }

    #[test]
    fn paris_uses_prevrandao() {
        let r = eth_at(true, true, true, true);
        assert_eq!(r.spec_id, SpecId::MERGE);
        assert!(!r.prevrandao_is_number_hash);
        assert!(r.header_has_basefee);
    }

    #[test]
    fn blob_base_fee_override_can_be_zero() {
        let mut s = xone_chainspec::mainnet().with_ethereum_rules();
        s.cancun = ForkBlock::At(0);
        s.prague = ForkBlock::Never;
        s.osaka = ForkBlock::Never;
        s.amsterdam = ForkBlock::Never;
        let r = rules(&s, 0).unwrap();
        let price = |e: &revm::context::BlockEnv| {
            e.blob_excess_gas_and_price
                .as_ref()
                .map(|b| b.blob_gasprice)
        };
        let computed = r.block_env(&XdcBlock {
            excess_blob_gas: Some(0),
            ..Default::default()
        });
        assert_eq!(price(&computed), Some(1));
        let overridden = r.block_env(&XdcBlock {
            excess_blob_gas: Some(0),
            blob_base_fee: Some(0),
            ..Default::default()
        });
        assert_eq!(price(&overridden), Some(0));
        let one = r.block_env(&XdcBlock {
            excess_blob_gas: Some(0),
            blob_base_fee: Some(1),
            ..Default::default()
        });
        assert_eq!(price(&one), Some(1));
    }

    /// the official Hive GraphQL genesis uses `shanghaiTime` / `cancunTime`, not `*Block`.
    fn hive_graphql_spec() -> ChainSpec {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/vectors/hive/graphql/genesis.json");
        let json = std::fs::read_to_string(p).expect("vendored Hive GraphQL genesis");
        ChainSpec::from_genesis_json(&json).expect("Hive GraphQL genesis")
    }

    #[test]
    fn hive_graphql_block_33_is_shanghai_post_merge_and_34_is_cancun() {
        let spec = hive_graphql_spec();
        assert!(spec.ethereum_rules);
        // Block 32 is still Frontier: the London ladder starts at 33, and shanghaiTime is 1444660030.
        let r32 = rules_at(&spec, 32, 1_444_660_029, U256::from(133_056u64)).unwrap();
        assert_eq!(r32.spec_id, SpecId::FRONTIER);
        assert!(!spec.is_post_merge(32, U256::from(133_056u64)));

        // Block 33: timestamp 1444660039 >= shanghaiTime, difficulty 0, type-2 tx + withdrawal.
        let r33 = rules_at(&spec, 33, 1_444_660_039, U256::ZERO).unwrap();
        assert_eq!(r33.spec_id, SpecId::SHANGHAI);
        assert!(spec.is_shanghai_at(33, 1_444_660_039));
        assert!(!spec.is_cancun_at(33, 1_444_660_039));
        assert!(spec.is_post_merge(33, U256::ZERO));

        // Block 34: timestamp 1444660049 >= cancunTime, type-3 blob tx.
        let r34 = rules_at(&spec, 34, 1_444_660_049, U256::ZERO).unwrap();
        assert_eq!(r34.spec_id, SpecId::CANCUN);
        assert!(spec.is_cancun_at(34, 1_444_660_049));
        // under Ethereum rules STATICCALL touches its callee before Istanbul too (geth)
        assert!(r32.static_call_touch);
    }

    #[test]
    fn xdc_networks_do_not_treat_zero_difficulty_as_the_merge() {
        let s = xone_chainspec::mainnet();
        assert!(!s.ethereum_rules);
        assert!(!s.is_post_merge(1, U256::ZERO));
        // A Hive time fork must not leak onto a built-in XDC spec (`eip7910` is None).
        assert!(!s.is_shanghai_at(1, u64::MAX));
        assert!(!s.is_cancun_at(1, u64::MAX));
    }

    /// EIP-7709 follows the devnet row `eip7709Time` on an Ethereum genesis, and is never on a
    /// built-in network or under XDC rules.
    #[test]
    fn eip7709_follows_its_devnet_row() {
        let genesis = |extra: &str| {
            format!(
                r#"{{"config":{{"chainId":1337,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
                "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
                "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
                "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0{extra}}},
                "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
                "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
                "baseFeePerGas":"0x7"}}"#,
                z = "0".repeat(64),
                a = "0".repeat(40),
            )
        };
        let on = |g: &str, t| {
            let s = xone_chainspec::ChainSpec::from_genesis_json(&genesis(g)).unwrap();
            rules_at(&s, 1, t, U256::ZERO).unwrap().eip7709
        };
        assert!(!on("", 1 << 40));
        assert!(!on(r#","eip7709Time":100"#, 99));
        assert!(on(r#","eip7709Time":100"#, 100));
        let hoodi = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
        assert!(!rules_at(&hoodi, 1, u64::MAX, U256::ZERO).unwrap().eip7709);
        let xdc = rules_at(&xone_chainspec::mainnet(), 1 << 40, u64::MAX, U256::ONE).unwrap();
        assert!(!xdc.eip7709);
    }

    /// EIP-8116 follows the devnet row `eip8116Time` on an Ethereum genesis at Amsterdam, and is
    /// never on a built-in network or under XDC rules.
    #[test]
    fn eip8116_follows_its_devnet_row() {
        let genesis = |extra: &str| {
            format!(
                r#"{{"config":{{"chainId":1337,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
                "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
                "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
                "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
                "osakaTime":0,"amsterdamTime":0{extra}}},
                "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
                "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
                "baseFeePerGas":"0x7"}}"#,
                z = "0".repeat(64),
                a = "0".repeat(40),
            )
        };
        let on = |g: &str, t| {
            let s = xone_chainspec::ChainSpec::from_genesis_json(&genesis(g)).unwrap();
            rules_at(&s, 1, t, U256::ZERO).unwrap().eip8116
        };
        assert!(!on("", 1 << 40));
        assert!(!on(r#","eip8116Time":100"#, 99));
        assert!(on(r#","eip8116Time":100"#, 100));
        let hoodi = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
        assert!(!rules_at(&hoodi, 1, u64::MAX, U256::ZERO).unwrap().eip8116);
        let xdc = rules_at(&xone_chainspec::mainnet(), 1 << 40, u64::MAX, U256::ONE).unwrap();
        assert!(!xdc.eip8116);
    }

    /// XDC rules run EIP-8141 and EIP-7851 from a custom genesis `bogotaTime`, and never on
    /// a built-in XDC network.
    #[test]
    fn xdc_rules_follow_a_custom_bogota_time() {
        let flags = |r: &XdcRules| (r.bogota, r.proof_frames, r.hegota0, r.set_self_delegate);
        let r = rules_at(&xone_chainspec::mainnet(), 1 << 40, u64::MAX, U256::ONE).unwrap();
        assert_eq!(flags(&r), (false, false, false, false));
        let mut g: serde_json::Value =
            serde_json::from_str(xone_chainspec::Network::Net2040.genesis_json()).unwrap();
        g["config"]["bogotaTime"] = 1_000u64.into();
        let s = xone_chainspec::ChainSpec::from_genesis_json(&g.to_string()).unwrap();
        let before = rules_at(&s, 30_000, 999, U256::ONE).unwrap();
        assert_eq!(flags(&before), (false, false, false, false));
        let at = rules_at(&s, 30_000, 1_000, U256::ONE).unwrap();
        assert!(!at.ethereum_rules);
        assert_eq!(flags(&at), (true, true, true, true));
    }
}
