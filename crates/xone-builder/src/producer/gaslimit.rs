//! The gas limit and the base fee of a block this node builds (`spec/producer/gas-limit.md`).
//!
//! geth `xdcGasLimit` (`miner/xdpos_worker.go:320-331`) and `core.CalcGasLimit`
//! (`core/block_validator.go:266-287`). Three rows of one chain:
//!
//! * no `DynamicGasLimitBlock` row (geth `nil`, mainnet): `CalcGasLimit(parent, max(420M, parent))`, the
//!   plateau rule (`xdcGasCeil`, `:333-338`);
//! * the row set, the child below it (`Unscheduled` included, which geth holds as a far block): the
//!   static ceiling of the miner, whatever the parent;
//! * the row set, the child at or above it: `CalcGasLimit(parent, ceiling)`.
//!
//! The base fee in the header is [`xone_evm::basefee`]: the 2500x tier from its own row.

use xone_chainspec::{ChainSpec, ForkBlock};

/// geth `params.XDCBlockGasLimit`, `params/protocol_params.go:37`.
pub const XDC_BLOCK_GAS_LIMIT: u64 = 420_000_000;
/// geth's default static ceiling of a miner, `miner.DefaultConfig.GasCeil` (`miner/miner.go:70`, the
/// `--miner.gaslimit` flag): what a geth validator of a chain with the `DynamicGasLimitBlock` row builds with unless
/// its operator set another. Below the row the child's limit IS the ceiling (`xdcGasLimit`), and the V2 header
/// check bounds the step to `parent / 1024` (`engine_v2/verifyHeader.go:117-123`), so a producer that used 420M there
/// on a chain of default geth validators (60M) sealed a block that every node, its own import included, refused.
pub const GETH_DEFAULT_GAS_CEIL: u64 = 60_000_000;
/// geth `params.GasLimitBoundDivisor`, `params/protocol_params.go:26`.
const BOUND_DIVISOR: u64 = 1024;
/// geth `params.MinGasLimit`, `params/protocol_params.go:27`.
const MIN_GAS_LIMIT: u64 = 5000;

/// geth `core.CalcGasLimit`: one step of at most `parent / 1024 - 1` toward `desired`. Go's `uint64`
/// arithmetic wraps, and so does this.
pub fn calc_gas_limit(parent: u64, desired: u64) -> u64 {
    let delta = (parent / BOUND_DIVISOR).wrapping_sub(1);
    let desired = desired.max(MIN_GAS_LIMIT);
    if parent < desired {
        return parent.wrapping_add(delta).min(desired);
    }
    if parent > desired {
        return parent.wrapping_sub(delta).max(desired);
    }
    parent
}

/// geth `xdcGasCeil` (`miner/xdpos_worker.go:333-338`): never aim below the parent's plateau.
pub fn plateau_ceil(parent: u64) -> u64 {
    parent.max(XDC_BLOCK_GAS_LIMIT)
}

/// The gas limit of block `number`, the child of a block with gas limit `parent`. `ceil` is the miner's
/// static ceiling (`--miner.gaslimit`, geth `Config.GasCeil`); it is read only on a chain with the row.
pub fn gas_limit(spec: &ChainSpec, parent: u64, number: u64, ceil: u64) -> u64 {
    gas_limit_with_floor(spec, parent, number, ceil, None)
}

/// Like [`gas_limit`], with an optional floor target (`--miner.gasfloor`, #1186). The floor is the
/// desired limit from the `DynamicGasLimitBlock` row; it is refused above the ceiling at the config
/// layer. Below the row the child's limit is still the ceiling. On a chain without the row neither
/// value is read: the plateau rule applies.
pub fn gas_limit_with_floor(
    spec: &ChainSpec,
    parent: u64,
    number: u64,
    ceil: u64,
    floor: Option<u64>,
) -> u64 {
    let desired = floor.filter(|&f| f > 0).map_or(ceil, |f| f.min(ceil));
    match spec.dynamic_gas_limit {
        ForkBlock::Never => calc_gas_limit(parent, plateau_ceil(parent)),
        row if row.is_active(number) => calc_gas_limit(parent, desired),
        _ => ceil,
    }
}

/// The header base fee of block `number`: the fixed tier of that number, none before `Eip1559Block`.
pub fn base_fee(spec: &ChainSpec, number: u64) -> Option<u64> {
    xone_evm::basefee::base_fee_for_block(spec, number)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A V2 block below the `DynamicGasLimitBlock` row whose parent was built by a default geth validator: the
    /// child must stay inside the 1/1024 bound of the V2 header check (gate D devnet, block 34).
    #[test]
    fn below_the_row_a_default_ceiling_stays_in_bound() {
        let mut spec = xone_chainspec::Network::Apothem.spec();
        spec.dynamic_gas_limit = ForkBlock::At(40);
        let parent = GETH_DEFAULT_GAS_CEIL;
        let child = gas_limit(&spec, parent, 34, GETH_DEFAULT_GAS_CEIL);
        assert!(child.abs_diff(parent) < parent / BOUND_DIVISOR, "{child}");
        // the old ceiling: out of bound, the block is refused
        let old = gas_limit(&spec, parent, 34, XDC_BLOCK_GAS_LIMIT);
        assert!(old.abs_diff(parent) >= parent / BOUND_DIVISOR);
    }

    /// The three rows of `--miner.gaslimit` (geth `xdcGasLimit`): below the row the child's limit is the
    /// ceiling itself, from the row it steps toward the ceiling, and on a chain without the row the ceiling
    /// is not read.
    #[test]
    fn the_ceiling_is_the_limit_below_the_row_a_target_from_it_and_unread_without_it() {
        let ceil = 84_000_000;
        let parent = 60_000_000;
        let mut spec = xone_chainspec::Network::Apothem.spec();
        spec.dynamic_gas_limit = ForkBlock::At(40);
        assert_eq!(gas_limit(&spec, parent, 39, ceil), ceil);
        assert_eq!(
            gas_limit(&spec, parent, 40, ceil),
            calc_gas_limit(parent, ceil)
        );
        assert_eq!(
            gas_limit(&spec, parent, 40, ceil),
            parent + parent / BOUND_DIVISOR - 1
        );
        spec.dynamic_gas_limit = ForkBlock::Never;
        assert_eq!(
            gas_limit(&spec, parent, 39, ceil),
            gas_limit(&spec, parent, 39, 5_000)
        );
    }

    /// #1186: a floor is the target from the row, never used below it or on a chain without the row,
    /// and is capped by the ceiling.
    #[test]
    fn a_floor_is_the_target_from_the_row_and_unread_without_it() {
        let ceil = 84_000_000;
        let floor = 70_000_000;
        let parent = 60_000_000;
        let mut spec = xone_chainspec::Network::Apothem.spec();
        spec.dynamic_gas_limit = ForkBlock::At(40);
        // below the row: the ceiling itself, the floor is not the limit
        assert_eq!(
            gas_limit_with_floor(&spec, parent, 39, ceil, Some(floor)),
            ceil
        );
        assert_eq!(
            gas_limit_with_floor(&spec, parent, 40, ceil, Some(floor)),
            calc_gas_limit(parent, floor)
        );
        // a floor above the ceiling is treated as the ceiling (config rejects this; defence in depth)
        assert_eq!(
            gas_limit_with_floor(&spec, parent, 40, ceil, Some(90_000_000)),
            calc_gas_limit(parent, ceil)
        );
        spec.dynamic_gas_limit = ForkBlock::Never;
        assert_eq!(
            gas_limit_with_floor(&spec, parent, 40, ceil, Some(floor)),
            gas_limit(&spec, parent, 40, ceil)
        );
    }
}
