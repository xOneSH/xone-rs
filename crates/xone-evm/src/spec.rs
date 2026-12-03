//! Which revm `SpecId` and which XDC couplings apply at a block.
//!
//! geth-XDC does not follow Ethereum's fork order: Istanbul rules start at
//! `TIPXDCXCancellationFee`, Berlin, London, Merge and Shanghai are marker forks that only add
//! opcodes, and the EIP-2929/3529/2565/3860 bundle starts at `Eip1559Block`. revm has one
//! `SpecId` per Ethereum fork, so the XDC rules are a `SpecId` plus the [`XdcRules`] below.

use alloy_primitives::{keccak256, B256, U256};
use revm::{
    context::{context_interface::block::BlobExcessGasAndPrice, BlockEnv, CfgEnv},
    primitives::{eip4844, hardfork::SpecId},
};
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
    /// Bogota (`bogotaTime`, Ethereum rules only): Amsterdam's `spec_id` plus the Bogota EIPs that
    /// xone-evm adds on top. Never set on an XDC network.
    pub bogota: bool,
    /// Canonical XDPoSChain v3: SELFDESTRUCT moves the whole wide balance
    /// (`ChainSpec::wide_balance_fix`, never on a built-in network).
    pub wide_balance_fix: bool,
}

fn active_after(f: ForkBlock, n: u64) -> bool {
    matches!(f, ForkBlock::At(at) if n > at)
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
    let _ = (time, difficulty);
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
    // geth `activePrecompiledContracts`: Byzantium to `TIPXDCXMinerDisable`, never with the
    // EIP-1559 Berlin set, Cancun or Prague.
    let xdcx_ended = spec.effective.tip_xdcx_miner_disable.is_active(n)
        || (spec.berlin.is_active(n) && bundle)
        || spec.cancun.is_active(n);
    let xdcx = spec.byzantium.is_active(n) && !xdcx_ended;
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
        bogota: false,
        wide_balance_fix: spec.wide_balance_fix.is_active(n),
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
    XdcRules {
        chain_id: spec.chain_id,
        spec_id,
        eip1559_bundle: spec.berlin.is_active(n),
        marker_opcodes: false,
        max_refund_quotient: if spec.london.is_active(n) { 5 } else { 2 },
        non_zero_calldata_gas: if spec.istanbul.is_active(n) { 16 } else { 68 },
        // upstream geth `StaticCall` touches the callee unconditionally (`AddBalance(addr, 0)`),
        // so EIP-161 deletes an empty callee from Byzantium on; only geth-XDC waits for Istanbul.
        static_call_touch: true,
        static_call_read_only: true,
        modexp_eip2565: spec.berlin.is_active(n),
        xdcx_precompiles: false,
        prevrandao_is_number_hash: false,
        header_has_basefee: spec.london.is_active(n),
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
        wide_balance_fix: false,
    }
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
    /// EIP-7843 SLOTNUM (Amsterdam). `0` when the header has no slot number.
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
            slot_num: b.slot_num,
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
}
