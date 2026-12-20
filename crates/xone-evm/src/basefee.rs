//! The fixed XDC base fee.
//!
//! XDC has an EIP-1559 header field and dynamic-fee transaction types but no market: the base fee
//! is a pure function of the block number (geth `params.XDCBaseFeeForBlock`,
//! `params/xdc_gas.go:36-42`), 12.5 gwei (`params/protocol_params.go:175`), and 50 times that, 625
//! gwei, from the `Gas2500xBlock` row (`:31-32`, `params/config.go:3418`). It is absent before
//! `Eip1559Block` (`IsEIP1559`, the row alone). The tier of a block is chosen by that block's own
//! number, so a child of the last block of a tier already carries the next tier: geth `CalcBaseFee`
//! looks up `parent.Number + 1` (`consensus/misc/eip1559/eip1559.go:121-127`). Nothing is
//! derived from the parent's gas use, and the fee is credited, not burned ([`crate::fees`]).

use alloy_primitives::U256;
use xone_chainspec::ChainSpec;

/// geth `params.XDCBaseFee`, `params/protocol_params.go:175`: 12.5 gwei.
pub const XDC_BASE_FEE: u64 = 12_500_000_000;
/// geth `gas2500xMultiplier`, `params/xdc_gas.go:32`.
pub const GAS_2500X_MULTIPLIER: u64 = 50;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BaseFeeError {
    /// geth `eip1559.go:66-69`: before `Eip1559Block` the header must have no base fee.
    #[error("invalid baseFee: have {have}, want <nil>")]
    Unexpected { have: U256 },
    /// geth `eip1559.go:84-86`.
    #[error("header is missing baseFee")]
    Missing,
    /// geth `eip1559.go:94-98`.
    #[error("invalid baseFee: have {have}, want {want}")]
    Wrong { have: U256, want: u64 },
}

/// geth `XDCBaseFeeForBlock` behind the `IsEIP1559` gate: what the header of block `number` must
/// carry, or `None` when it must carry none.
pub fn base_fee_for_block(spec: &ChainSpec, number: u64) -> Option<u64> {
    spec.is_eip1559(number)
        .then(|| xdc_base_fee_for_block(spec, number))
}

/// geth `params.XDCBaseFeeForBlock` itself (`params/xdc_gas.go:36-42`): the tier of block
/// `number`, without the `Eip1559Block` gate (its callers check what they need, e.g. the London
/// gate of `eth_feeHistory`'s next fee, `eth/gasprice/feehistory.go:93-97`).
pub fn xdc_base_fee_for_block(spec: &ChainSpec, number: u64) -> u64 {
    if spec.gas2500x.is_active(number) {
        XDC_BASE_FEE * GAS_2500X_MULTIPLIER
    } else {
        XDC_BASE_FEE
    }
}

/// geth `CalcBaseFee` for the child of block `parent_number` (`eip1559.go:121-127`).
pub fn child_base_fee(spec: &ChainSpec, parent_number: u64) -> Option<u64> {
    base_fee_for_block(spec, parent_number + 1)
}

/// geth `VerifyEIP1559Header` for an XDC chain (`eip1559.go:63-99`), the base-fee part: an exact
/// comparison with the block's tier, without the parent. The gas-limit check is the header verifier's.
pub fn verify(spec: &ChainSpec, number: u64, base_fee: Option<U256>) -> Result<(), BaseFeeError> {
    // Official Ethereum fixtures carry an arbitrary `currentBaseFee`. XDC's fixed-tier check
    // would reject them; under `ethereum_rules` the field must only be present from London on.
    if spec.ethereum_rules {
        return match (
            spec.is_eip1559(number) || spec.london.is_active(number),
            base_fee,
        ) {
            (false, None) => Ok(()),
            (false, Some(have)) => Err(BaseFeeError::Unexpected { have }),
            (true, None) => Err(BaseFeeError::Missing),
            (true, Some(_)) => Ok(()),
        };
    }
    match (base_fee_for_block(spec, number), base_fee) {
        (None, None) => Ok(()),
        (None, Some(have)) => Err(BaseFeeError::Unexpected { have }),
        (Some(_), None) => Err(BaseFeeError::Missing),
        (Some(want), Some(have)) if have == U256::from(want) => Ok(()),
        (Some(want), Some(have)) => Err(BaseFeeError::Wrong { have, want }),
    }
}

/// geth `params.ElasticityMultiplier` / `BaseFeeChangeDenominator` (`protocol_params.go`).
pub const ELASTICITY_MULTIPLIER: u64 = 2;
pub const BASE_FEE_CHANGE_DENOMINATOR: u64 = 8;

/// geth `CalcBaseFee` for an Ethereum parent (`consensus/misc/eip1559/eip1559.go`).
/// The base fee of the child of a parent with this `base_fee`, `gas_used` and `gas_limit`.
pub fn eip1559_next_base_fee(parent_base_fee: u64, gas_used: u64, gas_limit: u64) -> u64 {
    let target = gas_limit / ELASTICITY_MULTIPLIER;
    if gas_used == target || target == 0 {
        return parent_base_fee;
    }
    // u128: `parent_base_fee * gas delta` overflows u64 once the fee passes ~1e12 wei.
    let (base, target128) = (u128::from(parent_base_fee), u128::from(target));
    let step = |d: u64| {
        u64::try_from(base * u128::from(d) / target128 / u128::from(BASE_FEE_CHANGE_DENOMINATOR))
            .unwrap_or(u64::MAX)
    };
    if gas_used > target {
        parent_base_fee.saturating_add(step(gas_used - target).max(1))
    } else {
        parent_base_fee.saturating_sub(step(target - gas_used))
    }
}

#[cfg(test)]
mod eip1559_next_tests {
    use super::eip1559_next_base_fee;

    #[test]
    fn official_hive_rpc_compat_head_60() {
        // eth_getHeaderByNumber/get-latest and eth_baseFee/get-current-basefee.
        assert_eq!(
            eip1559_next_base_fee(0x00bc_78d4, 0x0003_7f84, 0x0beb_c200),
            0x00a4_f78e
        );
    }

    #[test]
    fn a_large_fee_does_not_overflow_the_delta() {
        // 2.1e12 * 1.5e7 > u64::MAX: EEST eip7918 test_reserve_price_boundary.
        assert_eq!(
            eip1559_next_base_fee(2_116_875_810_063, 30_000_000, 30_000_000),
            2_116_875_810_063 + 2_116_875_810_063 / 8
        );
    }

    proptest::proptest! {
        /// Row 71 for every gas limit (tested, not proved: Kani did not finish on the 128-bit division): up by at least one
        /// wei above the target (until u64::MAX), down by at most an eighth below it, unchanged at it.
        #[test]
        fn the_next_fee_moves_with_demand(fee: u64, used: u64, limit: u64) {
            let next = eip1559_next_base_fee(fee, used, limit);
            let target = limit / 2;
            if target == 0 || used == target {
                proptest::prop_assert_eq!(next, fee);
            } else if used > target {
                proptest::prop_assert!(next > fee || fee == u64::MAX);
            } else {
                proptest::prop_assert!(next <= fee && next >= fee - fee / 8);
            }
        }
    }
}
