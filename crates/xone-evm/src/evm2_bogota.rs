//! Bogota on evm2 (cargo feature `evm2-backend`): the opcodes revm runs under
//! [`XdcRules::bogota`](crate::spec::XdcRules::bogota) outside frame transactions, as one evm2
//! instruction table ([`execution_config`]) on Amsterdam's. It is the evm2 twin of
//! [`crate::bogota`]:
//!
//! - EIP-7851 `SETSELFDELEGATE` (0xA7, [`crate::evm2_self_delegate`]) and the CALL opcodes that
//!   resolve an `0xef0101` callee; `SELFDESTRUCT` is Amsterdam's, as EELS 58942c65 has it
//!   (EIP-4758 and EIP-8298 were dropped).
//!
//! The EIP-8141 frame opcodes (0xAA, 0xB0 to 0xB7) halt outside a frame transaction on revm; on
//! evm2 they are unassigned in Amsterdam's table and halt the same way. Frame transactions run
//! on revm only. EIP-8151 ECRECOVER is in [`crate::evm2_precompiles`].

use crate::evm2_xdc_tx::XdcTypes;
use ::evm2::{EvmConfig, ExecutionConfig, OpcodeConfig, SpecId};

/// Amsterdam's instruction table with the Bogota opcodes, and with the EIP-7709 `BLOCKHASH` when
/// `EIP7709` (the devnet row [`XdcRules::eip7709`](crate::spec::XdcRules::eip7709)).
#[allow(missing_copy_implementations, missing_debug_implementations)]
pub(crate) struct BogotaConfig<const EIP7709: bool>(());

impl<const EIP7709: bool> EvmConfig<XdcTypes> for BogotaConfig<EIP7709> {
    const BASE_SPEC_ID: SpecId = SpecId::AMSTERDAM;
    const OPCODE_CONFIG: &'static OpcodeConfig<XdcTypes> = &opcodes::<EIP7709>();
}

const fn opcodes<const EIP7709: bool>() -> OpcodeConfig<XdcTypes> {
    // 0xFF stays Amsterdam's SELFDESTRUCT (EELS 58942c65 dropped EIP-4758 SENDALL) and 0xA7 is
    // EIP-7851 SETSELFDELEGATE, with the CALL opcodes resolving an 0xef0101 callee
    let c = crate::evm2_self_delegate::with_self_delegate(OpcodeConfig::<XdcTypes>::base::<
        BogotaConfig<EIP7709>,
    >());
    if EIP7709 {
        crate::evm2_eip7709::with_eip7709(c)
    } else {
        c
    }
}

/// The Bogota instruction table, with the EIP-7709 `BLOCKHASH` when `eip7709`.
pub(crate) fn execution_config(eip7709: bool) -> ExecutionConfig<XdcTypes> {
    if eip7709 {
        ExecutionConfig::for_config::<BogotaConfig<true>>()
    } else {
        ExecutionConfig::for_config::<BogotaConfig<false>>()
    }
}
