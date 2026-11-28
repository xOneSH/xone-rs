//! The precompile set per fork row.
//!
//! geth `core/vm/contracts.go:110-120` (`PrecompiledContractsXDCBerlin`, MODEXP without EIP-2565),
//! `:240-286` (selection), `core/vm/contracts_xdc.go:92-125` (Cancun, Prague) and `:144-206` (the
//! XDCx precompiles, present until `TIPXDCXMinerDisable`). The set is a pure function of the chain
//! spec and the block number; it does not read the revm `SpecId`.

use alloy_primitives::{Address, Bytes};
use revm::{
    context_interface::{Cfg, ContextTr},
    handler::PrecompileProvider,
    interpreter::{CallInputs, Gas, InstructionResult, InterpreterResult},
    precompile::{
        blake2, bls12_381, bn254, kzg_point_evaluation, modexp, secp256r1, u64_to_address,
        Precompile, PrecompileHalt, PrecompileId, PrecompileOutput, PrecompileResult,
        PrecompileStatus, Precompiles,
    },
    primitives::AddressSet,
};
use std::collections::BTreeSet;
use xone_chainspec::ChainSpec;
#[cfg(not(xone_no_xdcx_privacy))]
use xone_xdcx_precompiles as xdcx;

/// Stand-ins when the LGPL-3.0-or-later `xone-xdcx-precompiles` component is left out
/// (`--cfg xone_no_xdcx_privacy`). A call to 0x1e or 0x28 is a fatal error that stops block
/// processing, so such a build refuses an XDC block that uses them instead of computing a
/// different state root.
#[cfg(xone_no_xdcx_privacy)]
mod xdcx {
    use revm::precompile::{PrecompileError, PrecompileResult};

    const MISSING: &str = "the XDCx privacy precompiles (0x1e, 0x28) are not in this build: \
         rebuild without --cfg xone_no_xdcx_privacy (LGPL-3.0-or-later component)";

    pub fn ring_signature(_: &[u8], _: u64, _: u64) -> PrecompileResult {
        Err(PrecompileError::Fatal(MISSING.into()))
    }

    pub fn bulletproof(_: &[u8], _: u64, _: u64) -> PrecompileResult {
        Err(PrecompileError::Fatal(MISSING.into()))
    }
}

use crate::spec::XdcRules;

const XDCX_RING_VERIFIER: Address = u64_to_address(0x1e);
const XDCX_BULLETPROOF: Address = u64_to_address(0x28);
const XDCX_LAST_PRICE: Address = u64_to_address(0x29);
const XDCX_EPOCH_PRICE: Address = u64_to_address(0x2a);
const KZG_POINT_EVALUATION: Address = u64_to_address(0x0a);

/// geth `core/vm/contracts_xdc.go:144-158`: 1 gas, 32 zero bytes.
fn xdcx_price(_: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
    if gas_limit < 1 {
        return Ok(PrecompileOutput::halt(PrecompileHalt::OutOfGas, reservoir));
    }
    Ok(PrecompileOutput::new(
        1,
        Bytes::from(vec![0u8; 32]),
        reservoir,
    ))
}

/// geth `core/vm/contracts_xdc.go:53-58`: costs the point evaluation gas and always fails.
fn kzg_unsupported(_: &[u8], _: u64, reservoir: u64) -> PrecompileResult {
    Ok(PrecompileOutput::halt(
        PrecompileHalt::Other("kzg point evaluation is not supported on XDC".into()),
        reservoir,
    ))
}

fn custom(name: &str, a: Address, f: revm::precompile::PrecompileFn) -> Precompile {
    Precompile::new(PrecompileId::Custom(name.to_owned().into()), a, f)
}

/// Which precompiles exist at a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PrecompileRow {
    pub byzantium: bool,
    pub istanbul: bool,
    pub prague: bool,
    /// MODEXP priced by EIP-7883 and P256VERIFY at 0x100 (geth `PrecompiledContractsXDCOsaka`).
    pub osaka: bool,
    pub modexp_eip2565: bool,
    pub xdcx: bool,
    /// Real EIP-4844 point evaluation at 0x0a (Cancun+ under `ethereum_rules` only).
    pub ethereum_kzg: bool,
    /// EIP-8151 (Bogota): ECRECOVER pays for the recovered account and returns nothing when that
    /// account holds code other than a delegation designation.
    pub bogota: bool,
}

/// geth `activePrecompiledContracts`, per rows of the chain spec.
pub fn row(spec: &ChainSpec, rules: &XdcRules, n: u64) -> PrecompileRow {
    PrecompileRow {
        byzantium: spec.byzantium.is_active(n),
        istanbul: if spec.ethereum_rules {
            rules.spec_id >= revm::primitives::hardfork::SpecId::ISTANBUL
        } else {
            spec.is_istanbul(n) || spec.berlin.is_active(n) || spec.cancun.is_active(n)
        },
        prague: if spec.ethereum_rules {
            rules.spec_id >= revm::primitives::hardfork::SpecId::PRAGUE
        } else {
            spec.prague.is_active(n)
        },
        osaka: if spec.ethereum_rules {
            rules.spec_id >= revm::primitives::hardfork::SpecId::OSAKA
        } else {
            spec.osaka.is_active(n)
        },
        modexp_eip2565: rules.modexp_eip2565,
        xdcx: !spec.ethereum_rules && rules.xdcx_precompiles,
        ethereum_kzg: spec.ethereum_rules
            && rules.spec_id >= revm::primitives::hardfork::SpecId::CANCUN,
        bogota: rules.bogota,
    }
}

impl PrecompileRow {
    fn build(&self) -> Precompiles {
        let mut p = Precompiles::homestead().clone();
        if self.byzantium {
            p.extend([
                if self.modexp_eip2565 {
                    modexp::BERLIN
                } else {
                    modexp::BYZANTIUM
                },
                bn254::add::BYZANTIUM,
                bn254::mul::BYZANTIUM,
                bn254::pair::BYZANTIUM,
            ]);
        }
        if self.istanbul {
            p.extend([
                bn254::add::ISTANBUL,
                bn254::mul::ISTANBUL,
                bn254::pair::ISTANBUL,
                blake2::FUN,
            ]);
        }
        if self.ethereum_kzg {
            p.extend([kzg_point_evaluation::POINT_EVALUATION]);
        } else if self.prague {
            // XDC Prague/Osaka: priced stub, always fails (geth contracts_xdc.go).
            p.extend([custom(
                "KZG_POINT_EVALUATION_UNSUPPORTED",
                KZG_POINT_EVALUATION,
                kzg_unsupported,
            )]);
        }
        if self.prague {
            p.extend(bls12_381::precompiles());
        }
        if self.osaka {
            p.extend([modexp::OSAKA, secp256r1::P256VERIFY_OSAKA]);
        }
        if self.xdcx {
            p.extend([
                custom("RING_SIG_VERIFY", XDCX_RING_VERIFIER, xdcx::ring_signature),
                custom("BULLET_PROOF_VERIFY", XDCX_BULLETPROOF, xdcx::bulletproof),
                custom("XDCX_LAST_PRICE", XDCX_LAST_PRICE, xdcx_price),
                custom("XDCX_EPOCH_PRICE", XDCX_EPOCH_PRICE, xdcx_price),
            ]);
        }
        p
    }

    /// Addresses a call runs as precompiles: the key set of geth `ActivePrecompiledContracts`.
    pub fn executing(&self) -> BTreeSet<Address> {
        self.build().addresses().copied().collect()
    }

    /// Addresses geth warms in the access list: `ActivePrecompiles`. It does not list the XDCx
    /// precompiles (geth `contracts_xdc.go:109-125`).
    pub fn warm(&self) -> BTreeSet<Address> {
        let xdcx = [
            XDCX_RING_VERIFIER,
            XDCX_BULLETPROOF,
            XDCX_LAST_PRICE,
            XDCX_EPOCH_PRICE,
        ];
        let mut s = self.executing();
        s.retain(|a| !xdcx.contains(a));
        s
    }

    /// Run one precompile with unlimited gas; `None` if the address is not a precompile here.
    pub fn run(&self, address: &Address, input: &[u8]) -> Option<PrecompileResult> {
        self.build()
            .get(address)
            .map(|p| p.execute(input, u64::MAX, 0))
    }
}

/// What stock revm does with a precompile output (`revm-handler` `precompile_provider.rs`, private):
/// success and revert keep their output and unspent gas, any halt burns all gas.
fn to_interpreter_result(out: PrecompileOutput, gas_limit: u64) -> InterpreterResult {
    let result = if out.gas_used > gas_limit {
        InstructionResult::PrecompileOOG
    } else {
        match &out.status {
            PrecompileStatus::Success => InstructionResult::Return,
            PrecompileStatus::Revert => InstructionResult::Revert,
            PrecompileStatus::Halt(h) if h.is_oog() => InstructionResult::PrecompileOOG,
            PrecompileStatus::Halt(_) => InstructionResult::PrecompileError,
        }
    };
    let mut gas = Gas::new(gas_limit);
    *gas.tracker_mut() = out.to_gas_tracker(gas_limit);
    if result.is_halt() {
        gas.spend_all();
        return InterpreterResult::new(result, Default::default(), gas);
    }
    InterpreterResult::new(result, out.bytes, gas)
}

/// revm `PrecompileProvider` over a [`PrecompileRow`]. `set_spec` is a no-op: the set does not
/// depend on the revm `SpecId`.
#[derive(Debug)]
pub struct XdcPrecompiles {
    set: Precompiles,
    warm: AddressSet,
    row: PrecompileRow,
    /// dest -> original address, for eth_simulateV1 `movePrecompileToAddress`.
    remaps: std::collections::HashMap<alloy_primitives::Address, alloy_primitives::Address>,
    /// Original addresses that have been moved away.
    removed: std::collections::HashSet<alloy_primitives::Address>,
}

/// #484: results of the pure, input-priced precompiles, shared by every execution of the process.
///
/// Only a successful output is kept, with the regular gas it charged; the key is the fork row (so
/// a MODEXP or BN254 repricing, or a precompile that appears or disappears at a fork, never reuses
/// a result of another row), the address and the exact input. A hit whose gas does not fit the
/// call's gas limit, and every failure, run the precompile again, so out-of-gas and error behaviour
/// is that of the uncached path. Inputs above [`result_cache::MAX_INPUT`] bypass the cache; two
/// generations of at most [`result_cache::GEN_BYTES`] bytes of input and output each bound it.
pub mod result_cache {
    use super::PrecompileRow;
    use alloy_primitives::{Address, Bytes};
    use revm::precompile::u64_to_address;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    /// Largest input cached.
    pub const MAX_INPUT: usize = 4096;
    /// Bytes (inputs plus outputs) per generation.
    pub const GEN_BYTES: usize = 4 << 20;

    type Key = (PrecompileRow, Address, Bytes);

    #[derive(Default)]
    struct Gens {
        cur: HashMap<Key, (u64, Bytes)>,
        cur_bytes: usize,
        old: HashMap<Key, (u64, Bytes)>,
    }

    static CACHE: Mutex<Option<Gens>> = Mutex::new(None);
    static HITS: AtomicU64 = AtomicU64::new(0);
    static MISSES: AtomicU64 = AtomicU64::new(0);

    /// ECRECOVER, SHA256, RIPEMD160, MODEXP, BN254 add/mul/pairing, BLAKE2F, the BLS12-381 set and
    /// P256VERIFY: deterministic functions of the input whose gas depends only on the input and the
    /// fork. IDENTITY (cheaper than a lookup), KZG and the XDCx precompiles are not cached.
    pub fn is_pure(a: &Address) -> bool {
        (1..=0x11).any(|n| n != 4 && n != 0x0a && *a == u64_to_address(n))
            || *a == u64_to_address(0x100)
    }

    /// `(hits, misses)` since the start.
    pub fn stats() -> (u64, u64) {
        (HITS.load(Ordering::Relaxed), MISSES.load(Ordering::Relaxed))
    }

    pub(super) fn get(row: PrecompileRow, a: Address, input: &[u8]) -> Option<(u64, Bytes)> {
        let key = (row, a, Bytes::copy_from_slice(input));
        let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let g = g.get_or_insert_with(Gens::default);
        if let Some(v) = g.cur.get(&key) {
            HITS.fetch_add(1, Ordering::Relaxed);
            return Some(v.clone());
        }
        if let Some(v) = g.old.remove(&key) {
            HITS.fetch_add(1, Ordering::Relaxed);
            insert(g, key, v.clone());
            return Some(v);
        }
        MISSES.fetch_add(1, Ordering::Relaxed);
        None
    }

    pub(super) fn put(row: PrecompileRow, a: Address, input: &[u8], gas: u64, out: Bytes) {
        let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        insert(
            g.get_or_insert_with(Gens::default),
            (row, a, Bytes::copy_from_slice(input)),
            (gas, out),
        );
    }

    fn insert(g: &mut Gens, key: Key, v: (u64, Bytes)) {
        let size = key.2.len() + v.1.len() + 64;
        if g.cur_bytes + size > GEN_BYTES {
            g.old = std::mem::take(&mut g.cur);
            g.cur_bytes = 0;
        }
        g.cur_bytes += size;
        g.cur.insert(key, v);
    }
}

impl XdcPrecompiles {
    pub fn new(row: &PrecompileRow) -> Self {
        let set = row.build();
        let mut warm = AddressSet::default();
        for a in row.warm() {
            warm.insert(a);
        }
        Self {
            set,
            warm,
            row: *row,
            remaps: std::collections::HashMap::new(),
            removed: std::collections::HashSet::new(),
        }
    }
}

impl XdcPrecompiles {
    /// The addresses of the fork's precompiles.
    pub fn addresses(&self) -> Vec<alloy_primitives::Address> {
        self.warm.iter().copied().collect()
    }

    /// Relocate precompiles for `eth_simulateV1` state overrides. The original
    /// address is no longer a precompile; the destination runs the same code. A pair
    /// `(addr, addr)` stops the precompile at `addr` without moving it.
    pub fn apply_moves(
        &mut self,
        moves: &[(alloy_primitives::Address, alloy_primitives::Address)],
    ) {
        for &(from, to) in moves {
            if from == to {
                // An override of the address without a move (#1970): the precompile stops there
                // and the account code runs. The address stays warm: EIP-2929 warms the fork's
                // precompile addresses, as geth's `Prepare` with `ActivePrecompiles(rules)`.
                self.removed.insert(from);
                continue;
            }
            self.remaps.insert(to, from);
            self.removed.insert(from);
            self.warm.remove(&from);
            // EIP-2929 only pre-warms the canonical precompile addresses. A
            // relocated destination is cold until touched (the tx `to` is
            // still warmed by the EVM). Pre-warming `to` under-charges an
            // inner CALL by the cold-account cost (Hive override-ecrecover).
        }
    }

    fn lookup(&self, address: &alloy_primitives::Address) -> Option<alloy_primitives::Address> {
        if self.removed.contains(address) {
            return None;
        }
        Some(*self.remaps.get(address).unwrap_or(address))
    }
}

/// The ECRECOVER precompile address.
const ECRECOVER: Address = Address::with_last_byte(1);

/// EIP-8151 (EELS `bogota/vm/precompiled_contracts/ecrecover.py`): a successful recovery also
/// pays a cold (3,000) or warm (100) access of the recovered account plus 100 for reading its
/// code, and warms it. The account is not loaded when that price does not fit, so an out-of-gas
/// call leaves no access behind. The output is empty when the account holds code that is not an
/// EIP-7702 delegation designation.
fn eip8151_restrict<CTX: ContextTr>(
    context: &mut CTX,
    out: &mut PrecompileOutput,
    gas_limit: u64,
) -> Result<(), String> {
    use revm::context_interface::journaled_state::JournalLoadError;
    use revm::context_interface::JournalTr;
    const WARM: u64 = 100;
    const COLD: u64 = 3_000; // Amsterdam COLD_ACCOUNT_ACCESS (EIP-8038)
    let recovered = Address::from_slice(&out.bytes[12..]);
    let left = gas_limit.saturating_sub(out.gas_used);
    if left < 2 * WARM {
        out.gas_used = out.gas_used.saturating_add(2 * WARM);
        return Ok(());
    }
    let is_cold = match context
        .journal_mut()
        .load_account_mut_skip_cold_load(recovered, left < COLD + WARM)
    {
        Ok(a) => a.is_cold,
        Err(JournalLoadError::ColdLoadSkipped) => {
            out.gas_used = out.gas_used.saturating_add(COLD + WARM);
            return Ok(());
        }
        Err(e) => return Err(format!("{e:?}")),
    };
    out.gas_used = out
        .gas_used
        .saturating_add(if is_cold { COLD } else { WARM } + WARM);
    let code = context
        .journal_mut()
        .code(recovered)
        .map_err(|e| e.to_string())?
        .data;
    let delegation = code.len() == 23 && code.starts_with(&[0xef, 0x01, 0x00]);
    if !code.is_empty() && !delegation {
        out.bytes = Bytes::new();
    }
    Ok(())
}

impl<CTX: ContextTr> PrecompileProvider<CTX> for XdcPrecompiles {
    type Output = InterpreterResult;

    fn set_spec(&mut self, _: <CTX::Cfg as Cfg>::Spec) -> bool {
        false
    }

    fn run(
        &mut self,
        context: &mut CTX,
        inputs: &CallInputs,
    ) -> Result<Option<InterpreterResult>, String> {
        let Some(addr) = self.lookup(&inputs.bytecode_address) else {
            return Ok(None);
        };
        let Some(p) = self.set.get(&addr) else {
            return Ok(None);
        };
        let input = inputs.input.as_bytes(context);
        let a = addr;
        let restricted_ecrecover = self.row.bogota && a == ECRECOVER;
        let cacheable = input.len() <= result_cache::MAX_INPUT
            && result_cache::is_pure(&a)
            && !restricted_ecrecover;
        if cacheable {
            if let Some((gas, bytes)) = result_cache::get(self.row, a, &input) {
                if gas <= inputs.gas_limit {
                    let out = PrecompileOutput::new(gas, bytes, inputs.reservoir);
                    return Ok(Some(to_interpreter_result(out, inputs.gas_limit)));
                }
            }
        }
        let mut out = p
            .execute(&input, inputs.gas_limit, inputs.reservoir)
            .map_err(|e| e.to_string())?;
        if cacheable
            && out.is_success()
            && out.gas_refunded == 0
            && out.state_gas_used == 0
            && out.gas_used <= inputs.gas_limit
        {
            result_cache::put(self.row, a, &input, out.gas_used, out.bytes.clone());
        }
        drop(input);
        if restricted_ecrecover && out.is_success() && out.bytes.len() == 32 {
            eip8151_restrict(context, &mut out, inputs.gas_limit)?;
        }
        Ok(Some(to_interpreter_result(out, inputs.gas_limit)))
    }

    fn warm_addresses(&self) -> &AddressSet {
        &self.warm
    }

    /// A call to an XDCx address must run it even though it is not warmed.
    fn contains(&self, address: &Address) -> bool {
        self.lookup(address).is_some_and(|a| self.set.contains(&a))
    }
}

#[cfg(test)]
mod kzg_set_tests {
    use super::*;
    fn row(ethereum_kzg: bool, prague: bool, xdcx: bool) -> PrecompileRow {
        PrecompileRow {
            byzantium: true,
            istanbul: true,
            prague,
            osaka: false,
            modexp_eip2565: true,
            xdcx,
            ethereum_kzg,
            bogota: false,
        }
    }

    #[test]
    fn ethereum_cancun_installs_point_evaluation() {
        let r = row(true, false, false);
        assert!(r.executing().contains(&KZG_POINT_EVALUATION));
        // too-short input is a precompile error after the 50_000 gas check, not a missing account
        let out = r
            .run(&KZG_POINT_EVALUATION, &[])
            .expect("0x0a is a precompile");
        assert!(out.is_err() || matches!(out, Ok(o) if !o.is_success()));
    }

    #[test]
    fn xdc_prague_keeps_the_failing_stub() {
        let r = row(false, true, false);
        assert!(r.executing().contains(&KZG_POINT_EVALUATION));
        let out = r
            .run(&KZG_POINT_EVALUATION, &[0u8; 192])
            .expect("0x0a is a stub")
            .expect("halt is Ok(halt)");
        assert!(!out.is_success());
    }

    /// 0x1e and 0x28 charge 100000 gas, return empty output on a valid proof and halt (all gas
    /// burnt) on an invalid one (XDPoSChain `contracts.go:785-829`).
    #[test]
    #[cfg(not(xone_no_xdcx_privacy))]
    fn xdcx_privacy_precompiles_run() {
        let r = row(false, false, true);
        // numRing = size = 0: XDPoSChain's Verify accepts the 80-byte empty signature.
        let ok = r
            .run(&XDCX_RING_VERIFIER, &[0u8; 80])
            .expect("0x1e is a precompile")
            .expect("not fatal");
        assert!(ok.is_success());
        assert_eq!(ok.gas_used, xdcx::PRIVACY_GAS);
        assert!(ok.bytes.is_empty());
        let bad = r
            .run(&XDCX_RING_VERIFIER, &[1u8; 80])
            .expect("0x1e is a precompile")
            .expect("not fatal");
        assert!(!bad.is_success());
        let bad = r
            .run(&XDCX_BULLETPROOF, &[0u8; 400])
            .expect("0x28 is a precompile")
            .expect("not fatal");
        assert!(!bad.is_success());
        let oog = xdcx::ring_signature(&[0u8; 80], xdcx::PRIVACY_GAS - 1, 0).expect("not fatal");
        assert!(!oog.is_success());
    }

    #[test]
    fn xdc_cancun_has_no_point_evaluation() {
        let r = row(false, false, false);
        assert!(!r.executing().contains(&KZG_POINT_EVALUATION));
        assert!(r.run(&KZG_POINT_EVALUATION, &[]).is_none());
    }
}

#[cfg(test)]
mod xdcx_price_tests {
    use super::*;

    /// Hacken F-2026-20606: the price precompiles 0x29 and 0x2a cost 1 gas and return 32 zero bytes, whatever
    /// the input, as geth-XDC `xdcxLastPrice` and `xdcxEpochPrice` (`core/vm/contracts_xdc.go:138-157`: the
    /// stateless form of canonical's reader of the trading state when there is none). Without gas they fail.
    #[test]
    fn audit_f20606_the_price_precompiles_cost_one_gas_and_return_zero() {
        for input in [&[][..], &[1u8; 64][..]] {
            let out = xdcx_price(input, 1, 7).expect("runs");
            assert_eq!(out.gas_used, 1);
            assert_eq!(out.bytes.as_ref(), &[0u8; 32][..]);
        }
        let out = xdcx_price(&[], 0, 7).expect("runs");
        assert!(out.is_halt(), "no gas: the call fails");
    }
}
