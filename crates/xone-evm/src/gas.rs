//! Gas rules that differ from stock revm: calldata price, refund cap and the intrinsic gas.

use revm::{
    context_interface::cfg::{
        gas::STANDARD_TOKEN_COST,
        gas_params::{Eip2780TxInfo, GasId, GasParams},
    },
    interpreter::InitialAndFloorGas,
    primitives::{hardfork::SpecId, U256},
};

use crate::spec::XdcRules;

/// EIP-8037: `tx.gas` is capped at 2^32-1. The EIP-7825 cap still applies only to execution-gas.
pub const TX_MAX_TOTAL_GAS_LIMIT: u64 = 4_294_967_295;

/// revm gas schedule of `rules.spec_id` with the XDC prices applied.
///
/// geth `core/state_transition.go:71-80` (`XDCPreEIP2028Calldata`) and `:127-134` for the
/// calldata price; `:1343-1363` (`calcRefund`) for the refund cap.
pub fn gas_params(rules: &XdcRules) -> GasParams {
    let mut g = GasParams::new_spec(rules.spec_id);
    g.override_gas([
        (
            GasId::tx_token_non_zero_byte_multiplier(),
            rules.non_zero_calldata_gas / STANDARD_TOKEN_COST,
        ),
        (GasId::max_refund_quotient(), rules.max_refund_quotient),
    ]);
    if rules.eip3298 {
        // EIP-3298: `STORAGE_CLEAR_REFUND` leaves the schedule, and with it both EIP-8038 rules
        // that use it (the grant on clearing and its reversal on restoring); the cap is the
        // quotient of 1 already in `rules`
        g.override_gas([(GasId::sstore_clearing_slot_refund(), 0)]);
    }
    if rules.amsterdam_port {
        g.override_gas([
            (
                GasId::tx_access_list_address_cost(),
                XDC_AMSTERDAM_ACCESS_LIST_ADDRESS_GAS,
            ),
            (
                GasId::tx_access_list_storage_key_cost(),
                XDC_AMSTERDAM_ACCESS_LIST_STORAGE_KEY_GAS,
            ),
        ]);
    }
    g
}

/// The XDC Amsterdam access-list entry price, as geth-XDC at `conformance/PIN` charges it in
/// `IntrinsicGas` (`core/state_transition.go:141-171`): the EIP-8038 base (2,900 an address, 2,000 a
/// storage key; `params/protocol_params.go:132-133`) plus the EIP-7981 charge for the entry's bytes as
/// calldata tokens, 4 tokens a byte at the EIP-7976 16 gas a token. revm's Amsterdam table has the
/// same values; the constants stay explicit because the evm2 engine (`evm2_engine.rs`) reads them.
pub(crate) const XDC_AMSTERDAM_ACCESS_LIST_ADDRESS_GAS: u64 = 2_900 + 20 * 4 * 16;
pub(crate) const XDC_AMSTERDAM_ACCESS_LIST_STORAGE_KEY_GAS: u64 = 2_000 + 32 * 4 * 16;

/// EIP-8131 `FLOOR_GAS_PER_BYTE`.
pub const EIP8131_FLOOR_GAS_PER_BYTE: u64 = 64;
/// EIP-8131 `AUTHORIZATION_BYTES`: an EIP-7702 authorization tuple, its largest valid RLP encoding.
pub const EIP8131_AUTHORIZATION_BYTES: u64 = 133;
/// EIP-8131 `BLOB_VERSIONED_HASH_BYTES`.
pub const EIP8131_BLOB_VERSIONED_HASH_BYTES: u64 = 32;

/// What EIP-8131 (devnet row, [`XdcRules::eip8131`]) adds to the Amsterdam floor: 64 gas per byte
/// of each authorization tuple (133) and each blob versioned hash (32). The calldata and access-list
/// terms of its `tx_floor` are already the Amsterdam floor (EIP-7976 and EIP-7981 price both at 64
/// gas a byte on the EIP-2780 base), so only these two terms are new. 0 without the row.
pub fn eip8131_floor_extra(rules: &XdcRules, authorizations: u64, blob_hashes: u64) -> u64 {
    if !rules.eip8131 {
        return 0;
    }
    let bytes = EIP8131_AUTHORIZATION_BYTES
        .saturating_mul(authorizations)
        .saturating_add(EIP8131_BLOB_VERSIONED_HASH_BYTES.saturating_mul(blob_hashes));
    EIP8131_FLOOR_GAS_PER_BYTE.saturating_mul(bytes)
}

/// The EIP-7623 floor is priced with 4 tokens per non-zero byte whatever the calldata price:
/// geth `FloorDataGas` does not read `XDCPreEIP2028Calldata`. revm shares one multiplier for the
/// intrinsic gas and the floor, so the floor comes from the stock schedule.
pub fn floor_params(rules: &XdcRules) -> GasParams {
    GasParams::new_spec(rules.spec_id)
}

/// From Amsterdam the base of the intrinsic gas and of the calldata floor is priced by what the
/// transaction does (geth `intrinsicBaseGasEIP2780`, `core/state_transition.go:200-228`): a create,
/// a self-transfer, and whether it carries value. Before it there is nothing to say.
pub fn eip2780(rules: &XdcRules, value: U256, is_self_transfer: bool) -> Option<Eip2780TxInfo> {
    (rules.spec_id >= SpecId::AMSTERDAM).then_some(Eip2780TxInfo {
        value,
        is_self_transfer,
    })
}

/// Intrinsic gas of a message: geth `IntrinsicGas` (`core/state_transition.go:84`) called with the
/// rules copy that `execute` builds (`:803-806`). Access lists and authorizations are counted by
/// number of addresses and storage keys.
pub fn intrinsic_gas(
    rules: &XdcRules,
    data: &[u8],
    create: bool,
    access_list_accounts: u64,
    access_list_storages: u64,
    eip2780: Option<Eip2780TxInfo>,
) -> InitialAndFloorGas {
    gas_params(rules).initial_tx_gas(
        data,
        create,
        access_list_accounts,
        access_list_storages,
        0,
        eip2780,
    )
}

/// The two gas tables of a block, built once: building them costs far more than pricing a message with
/// them, and the transaction pool prices every transaction it is offered.
pub struct IntrinsicTables {
    params: GasParams,
    floor: GasParams,
    /// [`XdcRules::eip8131`]: authorizations and blob versioned hashes join the floor.
    eip8131: bool,
}

impl IntrinsicTables {
    pub fn new(rules: &XdcRules) -> Self {
        Self {
            params: gas_params(rules),
            floor: floor_params(rules),
            eip8131: rules.eip8131,
        }
    }

    /// `(intrinsic gas, EIP-7623 floor)` of a message, as [`intrinsic_gas`] and [`floor_params`] give them.
    pub fn of(
        &self,
        data: &[u8],
        create: bool,
        access_list_accounts: u64,
        access_list_storages: u64,
        eip2780: Option<Eip2780TxInfo>,
    ) -> (u64, u64) {
        self.of_auth(
            data,
            create,
            access_list_accounts,
            access_list_storages,
            0,
            0,
            eip2780,
        )
    }

    /// [`Self::of`] with the EIP-7702 authorization-list length counted in the intrinsic gas, and,
    /// under EIP-8131, the authorizations and the blob versioned hashes counted in the floor.
    #[allow(clippy::too_many_arguments)] // the counts of one transaction, as revm takes them
    pub fn of_auth(
        &self,
        data: &[u8],
        create: bool,
        access_list_accounts: u64,
        access_list_storages: u64,
        authorization_list_num: u64,
        blob_hashes: u64,
        eip2780: Option<Eip2780TxInfo>,
    ) -> (u64, u64) {
        let intrinsic = self.params.initial_tx_gas(
            data,
            create,
            access_list_accounts,
            access_list_storages,
            authorization_list_num,
            eip2780,
        );
        let floor = self.floor.initial_tx_gas(
            data,
            create,
            access_list_accounts,
            access_list_storages,
            authorization_list_num,
            eip2780,
        );
        let extra = if self.eip8131 {
            EIP8131_FLOOR_GAS_PER_BYTE.saturating_mul(
                EIP8131_AUTHORIZATION_BYTES
                    .saturating_mul(authorization_list_num)
                    .saturating_add(EIP8131_BLOB_VERSIONED_HASH_BYTES.saturating_mul(blob_hashes)),
            )
        } else {
            0
        };
        (
            intrinsic.initial_total_gas(),
            floor.floor_gas().saturating_add(extra),
        )
    }
}
