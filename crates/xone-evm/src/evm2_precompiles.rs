//! The XDC precompile sets on evm2 (cargo feature `evm2-backend`).
//!
//! The set is the revm one: a pure function of the [`PrecompileRow`] (chain spec and block
//! number), built once per row. The standard precompiles run evm2's own implementations on the
//! lean crypto set ADR-002 allows (libsecp256k1, blst, arkworks BN254, aurora modexp, p256); the
//! XDC parts are added here through evm2's `PrecompileProvider`:
//!
//! - XDC Berlin: MODEXP keeps the Byzantium price until `modexp_eip2565` (geth
//!   `PrecompiledContractsXDCBerlin`);
//! - XDC Prague/Osaka: 0x0a is a stub that always fails (geth `contracts_xdc.go:53-58`);
//! - XDCx 0x1e and 0x28 from the LGPL `xone-xdcx-precompiles` crate (fatal stand-ins under
//!   `--cfg xone_no_xdcx_privacy`) and the 0x29/0x2a price precompiles, until
//!   `TIPXDCXMinerDisable`; they execute but are not warmed (geth `ActivePrecompiles`);
//! - 0x08 runs xOneRS's cheaper G2 subgroup check and falls back to evm2 for every input
//!   it does not decode, as on revm;
//! - pure precompiles share the process result cache with revm under their own engine key.
//!
//! - Bogota, and an XDC `restrictedEcrecoverBlock` row: ECRECOVER also pays for and reads the
//!   recovered account (EIP-8151, [`eip8151`]), as
//!   `eip8151_restrict` on revm; that call is never cached.

use crate::evm2_xdc_tx::XdcTypes;
use crate::precompiles::{
    bn254_pairing, result_cache, Outcome, PrecompileRow, XDCX_BULLETPROOF, XDCX_EPOCH_PRICE,
    XDCX_LAST_PRICE, XDCX_RING_VERIFIER,
};
use ::evm2::{
    evm::{
        precompile::{PrecompileOutput, PrecompileProvider},
        Db, EmptyDB, PrewarmSet, SystemTx,
    },
    interpreter::{GasTracker, Host as _, InstrStop, Message, Word},
    precompiles::{self as p, MovePrecompileError, PrecompileId, PrecompileMap, PrecompileResult},
    Evm, ExecutionConfig, HostError, LoadError, PrecompileHalt, SpecId, Version,
};
use alloy_primitives::{Address, Bytes};
use std::{collections::HashMap, sync::Arc};

/// geth `core/vm/contracts_xdc.go:144-158`: 1 gas, 32 zero bytes.
fn xdcx_price(_: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    gas.spend(1)?;
    Ok(PrecompileOutput::new(Bytes::from(vec![0u8; 32])))
}

/// geth `core/vm/contracts_xdc.go:53-58`: always fails, so all gas is burnt.
fn kzg_unsupported(_: &[u8], _: &mut GasTracker) -> PrecompileResult {
    Err(PrecompileHalt::Other("kzg point evaluation is not supported on XDC".into()).into())
}

/// Adapts the 0x1e and 0x28 precompiles of the LGPL-3.0-or-later component to evm2.
#[cfg(not(xone_no_xdcx_privacy))]
mod xdcx {
    use super::{Bytes, GasTracker, PrecompileHalt, PrecompileOutput, PrecompileResult};
    use xone_xdcx_precompiles::{self as lgpl, Halt};

    fn adapt(r: Result<u64, Halt>, gas: &mut GasTracker) -> PrecompileResult {
        match r {
            Ok(used) => {
                gas.spend(used)?;
                Ok(PrecompileOutput::new(Bytes::new()))
            }
            Err(Halt::OutOfGas) => Err(PrecompileHalt::OutOfGas.into()),
            Err(Halt::Failed(e)) => Err(PrecompileHalt::Other(e.into()).into()),
        }
    }

    pub fn ring_signature(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        adapt(lgpl::ring_signature(input, gas.remaining()), gas)
    }

    pub fn bulletproof(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        adapt(lgpl::bulletproof(input, gas.remaining()), gas)
    }
}

/// Without the LGPL component a call to 0x1e or 0x28 is fatal, as on revm.
#[cfg(xone_no_xdcx_privacy)]
mod xdcx {
    use super::{GasTracker, PrecompileResult};
    use ::evm2::PrecompileError;

    #[derive(Debug, thiserror::Error)]
    #[error(
        "the XDCx privacy precompiles (XDCX_RING_VERIFIER, 0x28) are not in this build: rebuild without \
         --cfg xone_no_xdcx_privacy (LGPL-3.0-or-later component)"
    )]
    struct Missing;

    pub fn ring_signature(_: &[u8], _: &mut GasTracker) -> PrecompileResult {
        Err(PrecompileError::fatal(Missing))
    }

    pub fn bulletproof(_: &[u8], _: &mut GasTracker) -> PrecompileResult {
        Err(PrecompileError::fatal(Missing))
    }
}

/// 0x08 with the cheaper G2 subgroup check; out of gas, a bad length and every point the
/// fast path does not accept go to evm2's own pairing, which then halts as it always does.
fn bn254_pair(input: &[u8], per_pair: u64, base: u64, gas: &mut GasTracker) -> PrecompileResult {
    let pairs = u64::try_from(input.len() / 192).unwrap_or(u64::MAX);
    let cost = pairs.saturating_mul(per_pair).saturating_add(base);
    match (cost <= gas.remaining())
        .then(|| bn254_pairing(input))
        .flatten()
    {
        Some(ok) => {
            gas.spend(cost)?;
            let mut out = [0u8; 32];
            out[31] = ok.into();
            Ok(PrecompileOutput::new(out.to_vec().into()))
        }
        None => p::bn254::run_pair(input, per_pair, base, gas),
    }
}

/// geth `params.Bn256PairingBaseGasByzantium` and `Bn256PairingPerPointGasByzantium`.
fn bn254_pair_byzantium(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    bn254_pair(input, 80_000, 100_000, gas)
}

/// geth `params.Bn256PairingBaseGasIstanbul` and `Bn256PairingPerPointGasIstanbul` (EIP-1108).
fn bn254_pair_istanbul(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
    bn254_pair(input, 34_000, 45_000, gas)
}

// addresses as expressions: evm2's literal form calls its crate-private `u64_to_address`
::evm2::define_precompiles! {
    const BN254_PAIR_BYZANTIUM = (Address::with_last_byte(0x08), PrecompileId::Bn254Pairing) => bn254_pair_byzantium;
    const BN254_PAIR_ISTANBUL = (Address::with_last_byte(0x08), PrecompileId::Bn254Pairing) => bn254_pair_istanbul;
    const KZG_POINT_EVALUATION_UNSUPPORTED =
        (Address::with_last_byte(0x0a), PrecompileId::custom("KZG_POINT_EVALUATION_UNSUPPORTED")) => kzg_unsupported;
    const RING_SIG_VERIFY = (XDCX_RING_VERIFIER, PrecompileId::custom("RING_SIG_VERIFY")) => xdcx::ring_signature;
    const BULLET_PROOF_VERIFY =
        (XDCX_BULLETPROOF, PrecompileId::custom("BULLET_PROOF_VERIFY")) => xdcx::bulletproof;
    const XDCX_LAST_PRICE_PC = (XDCX_LAST_PRICE, PrecompileId::custom("XDCX_LAST_PRICE")) => xdcx_price;
    const XDCX_EPOCH_PRICE_PC = (XDCX_EPOCH_PRICE, PrecompileId::custom("XDCX_EPOCH_PRICE")) => xdcx_price;
}

#[cfg(feature = "pq-devnet")]
mod pq {
    use super::{GasTracker, PrecompileHalt, PrecompileId, PrecompileOutput, PrecompileResult};
    use crate::precompiles::pq_devnet;

    fn verify(
        input: &[u8],
        gas: &mut GasTracker,
        run: revm::precompile::PrecompileFn,
    ) -> PrecompileResult {
        let out = run(input, gas.remaining(), 0)
            .map_err(|err| PrecompileHalt::Other(err.to_string().into()))?;
        if !out.is_success() {
            return Err(PrecompileHalt::OutOfGas.into());
        }
        gas.spend(out.gas_used)?;
        Ok(PrecompileOutput::new(out.bytes))
    }

    fn mldsa65(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        verify(input, gas, pq_devnet::mldsa65)
    }

    fn slhdsa(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        verify(input, gas, pq_devnet::slhdsa_sha2_128s)
    }

    fn mldsa87(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        verify(input, gas, pq_devnet::mldsa87)
    }

    fn mldsa44(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        verify(input, gas, pq_devnet::mldsa44)
    }

    fn pq_verify_0101(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        verify(input, gas, pq_devnet::pq_verify_0101)
    }

    fn pq_verify_0101_extended(input: &[u8], gas: &mut GasTracker) -> PrecompileResult {
        verify(input, gas, pq_devnet::pq_verify_0101_extended)
    }

    ::evm2::define_precompiles! {
        pub(super) const VERIFY_MLDSA65 =
            (pq_devnet::MLDSA65_ADDRESS, PrecompileId::custom("VERIFY_MLDSA65")) => mldsa65;
        pub(super) const VERIFY_SLHDSA_SHA2_128S =
            (pq_devnet::SLHDSA_ADDRESS, PrecompileId::custom("VERIFY_SLHDSA_SHA2_128S")) => slhdsa;
        pub(super) const VERIFY_MLDSA87 =
            (pq_devnet::MLDSA87_ADDRESS, PrecompileId::custom("VERIFY_MLDSA87")) => mldsa87;
        pub(super) const MLDSA44VERIFY =
            (pq_devnet::MLDSA44_ADDRESS, PrecompileId::custom("MLDSA44VERIFY")) => mldsa44;
        pub(super) const PQ_VERIFY =
            (pq_devnet::PQ_VERIFY_ADDRESS, PrecompileId::custom("PQ_VERIFY")) => pq_verify_0101;
        pub(super) const PQ_VERIFY_EXTENDED =
            (pq_devnet::PQ_VERIFY_ADDRESS, PrecompileId::custom("PQ_VERIFY")) => pq_verify_0101_extended;
    }
}

/// The executing set of a row and the subset that is warmed.
#[derive(Clone, Debug)]
struct Built {
    map: PrecompileMap<XdcTypes>,
    warm: PrecompileMap<XdcTypes>,
}

/// The same rows and order of insertion as `PrecompileRow::build` on revm.
fn build(row: &PrecompileRow) -> Built {
    let mut m = PrecompileMap::with_capacity(32);
    m.extend([
        p::SECP256K1_ECRECOVER(),
        p::SHA256(),
        p::RIPEMD160(),
        p::IDENTITY(),
    ]);
    if row.byzantium {
        m.extend([
            if row.modexp_eip2565 {
                p::MODEXP_BERLIN()
            } else {
                p::MODEXP_BYZANTIUM()
            },
            p::BN254_ADD_BYZANTIUM(),
            p::BN254_MUL_BYZANTIUM(),
            BN254_PAIR_BYZANTIUM(),
        ]);
    }
    if row.istanbul {
        m.extend([
            p::BN254_ADD_ISTANBUL(),
            p::BN254_MUL_ISTANBUL(),
            BN254_PAIR_ISTANBUL(),
            p::BLAKE2F(),
        ]);
    }
    if row.ethereum_kzg {
        m.extend([p::KZG_POINT_EVALUATION()]);
    } else if row.prague {
        m.extend([KZG_POINT_EVALUATION_UNSUPPORTED()]);
    }
    if row.prague {
        m.extend([
            p::BLS12_381_G1_ADD(),
            p::BLS12_381_G1_MSM(),
            p::BLS12_381_G2_ADD(),
            p::BLS12_381_G2_MSM(),
            p::BLS12_381_PAIRING(),
            p::BLS12_381_MAP_FP_TO_G1(),
            p::BLS12_381_MAP_FP2_TO_G2(),
        ]);
    }
    if row.osaka {
        m.extend([p::MODEXP_OSAKA(), p::P256VERIFY_OSAKA()]);
    }
    #[cfg(feature = "pq-devnet")]
    if row.pq_devnet {
        m.extend([pq::VERIFY_MLDSA65(), pq::VERIFY_SLHDSA_SHA2_128S()]);
    }
    #[cfg(feature = "pq-devnet")]
    if row.pq_fixed_verify {
        m.extend([pq::VERIFY_MLDSA87(), pq::MLDSA44VERIFY()]);
    }
    #[cfg(feature = "pq-devnet")]
    if row.pq_verify {
        if row.pq_verify_extended {
            m.extend([pq::PQ_VERIFY_EXTENDED()]);
        } else {
            m.extend([pq::PQ_VERIFY()]);
        }
    }
    let mut warm = m.clone();
    if row.xdcx {
        m.extend([
            RING_SIG_VERIFY(),
            BULLET_PROOF_VERIFY(),
            XDCX_LAST_PRICE_PC(),
            XDCX_EPOCH_PRICE_PC(),
        ]);
    }
    m.shrink_to_fit();
    warm.shrink_to_fit();
    Built { map: m, warm }
}

/// evm2 `PrecompileProvider` over a [`PrecompileRow`], the evm2 twin of
/// [`crate::precompiles::XdcPrecompiles`].
#[derive(Clone, Debug)]
pub struct XdcEvm2Precompiles {
    /// Shared per row; copied on the first [`PrecompileProvider::move_precompiles`].
    set: Arc<Built>,
    row: PrecompileRow,
    /// Moved address -> the precompile's own address (the result cache key).
    origin: HashMap<Address, Address>,
}

impl XdcEvm2Precompiles {
    /// The provider of `row`; the set of a row is built once per process.
    pub fn new(row: &PrecompileRow) -> Result<Self, &'static str> {
        type Rows = HashMap<PrecompileRow, Arc<Built>>;
        static ROWS: std::sync::RwLock<Option<Rows>> = std::sync::RwLock::new(None);
        let cached = ROWS
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|m| m.get(row).cloned());
        let set = match cached {
            Some(set) => set,
            None => ROWS
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert_with(Default::default)
                .entry(*row)
                .or_insert_with(|| Arc::new(build(row)))
                .clone(),
        };
        Ok(Self {
            set,
            row: *row,
            origin: HashMap::new(),
        })
    }

    /// The addresses geth warms (`ActivePrecompiles`): the executing set less the XDCx ones.
    pub fn warm(&self) -> Vec<Address> {
        self.set.warm.addresses().collect()
    }
}

impl PrecompileProvider<XdcTypes> for XdcEvm2Precompiles {
    fn addresses(&self) -> Vec<Address> {
        self.set.map.addresses().collect()
    }

    fn warm_addresses(&self, warm: &mut PrewarmSet) {
        self.set.warm.warm_addresses(warm);
    }

    fn precompile_ids(&self) -> Vec<(Address, PrecompileId)> {
        self.set
            .map
            .addresses()
            .filter_map(|a| Some((a, self.set.map.get(&a)?.id().clone())))
            .collect()
    }

    fn contains(&self, address: &Address) -> bool {
        self.set.map.contains(address)
    }

    /// As `XdcPrecompiles::apply_moves` on revm (eth_simulateV1 `movePrecompileToAddress`): the
    /// destination runs the precompile and the source no longer does, nor is it warm any more; a
    /// pair `(a, a)` stops the precompile at `a` and leaves `a` warm. Unlike revm, a source that
    /// is not a precompile is refused before anything changes (evm2's trait contract).
    fn move_precompiles(
        &mut self,
        moves: &[(Address, Address)],
    ) -> Result<(), MovePrecompileError> {
        if let Some((from, _)) = moves.iter().find(|(from, _)| !self.contains(from)) {
            return Err(MovePrecompileError::NotAPrecompile(*from));
        }
        if moves.is_empty() {
            return Ok(());
        }
        let set = Arc::make_mut(&mut self.set);
        for &(from, to) in moves {
            if from == to {
                set.map.remove(from);
                continue;
            }
            if let Some(pc) = set.map.remove(from) {
                set.map.insert(pc.with_address(to));
            }
            set.warm.remove(from);
            let own = self.origin.remove(&from).unwrap_or(from);
            self.origin.insert(to, own);
        }
        Ok(())
    }

    fn execute(
        &mut self,
        evm: &mut Evm<'_, XdcTypes>,
        message: &Message<XdcTypes>,
        gas: &mut GasTracker,
    ) -> Option<PrecompileResult> {
        let target = message.call_target;
        let pc = self.set.map.get(&target)?;
        let own = self.origin.get(&target).copied().unwrap_or(target);
        if let Some(cold) = self.row.eip8151_cold().filter(|_| own == ECRECOVER) {
            // EIP-8151 with the 2,800 base: the stock 3,000 runs on 200 more gas, so it halts
            // exactly below 2,800 and leaves what a 2,800 charge leaves
            let discount = self.row.ecrecover_discount();
            let (limit, left) = (gas.limit(), gas.remaining());
            if discount != 0 {
                gas.set_limit(limit.saturating_add(discount));
                gas.set_remaining(left.saturating_add(discount));
            }
            let ran = pc.run()(evm, message, gas);
            if discount != 0 {
                gas.set_limit(limit);
                gas.set_remaining(gas.remaining().min(left));
            }
            return Some(
                ran.and_then(|out| eip8151(evm, message, out, gas, cold, self.row.bogota)),
            );
        }
        let cached_input = result_cache::is_pure(&own)
            .then(|| evm.message_input(message))
            .filter(|i| i.len() <= result_cache::MAX_INPUT)
            .map(Bytes::copy_from_slice);
        let engine = result_cache::Engine::Evm2;
        if let Some(input) = &cached_input {
            if let Some((used, out)) = result_cache::get(engine, self.row, own, input) {
                if used <= gas.remaining() {
                    return Some(
                        gas.spend(used)
                            .map_err(Into::into)
                            .map(|()| PrecompileOutput::new(out)),
                    );
                }
            }
        }
        let before = gas.remaining();
        let r = pc.run()(evm, message, gas);
        if let (Some(input), Ok(out)) = (&cached_input, &r) {
            let used = before - gas.remaining();
            result_cache::put(
                engine,
                self.row,
                own,
                input.clone(),
                used,
                out.clone().into_bytes(),
            );
        }
        Some(r)
    }
}

/// The ECRECOVER precompile address.
const ECRECOVER: Address = Address::with_last_byte(1);

/// EIP-8151 (EELS `bogota/vm/precompiled_contracts/ecrecover.py`), as `eip8151_restrict` on revm:
/// a successful recovery also pays a cold (`cold`) or warm (100) access of the recovered account
/// plus 100 for reading its code, and warms it. The account is not loaded when that price does
/// not fit, so an out-of-gas call leaves no access behind. The output is empty when the account
/// holds code that is not an EIP-7702 delegation designation.
fn eip8151(
    evm: &mut Evm<'_, XdcTypes>,
    message: &Message<XdcTypes>,
    out: PrecompileOutput,
    gas: &mut GasTracker,
    cold: u64,
    vouch: bool,
) -> PrecompileResult {
    const WARM: u64 = 100;
    let Ok(word) = <[u8; 32]>::try_from(out.bytes()) else {
        return Ok(out);
    };
    let recovered = Address::from_slice(&word[12..]);
    let left = gas.remaining();
    if left < 2 * WARM {
        gas.spend(2 * WARM)?;
        return Ok(out);
    }
    let mut acct = match evm
        .state_mut()
        .account_with_skip(&recovered, left < cold + WARM)
    {
        Ok(a) => a,
        Err(LoadError::ColdLoadSkipped) => {
            gas.spend(cold + WARM)?;
            return Ok(out);
        }
        Err(e) => return Err(HostError::from(e).into()),
    };
    let was_cold = acct.warm();
    let code = acct.load_code()?;
    drop(acct);
    gas.spend(if was_cold { cold } else { WARM } + WARM)?;
    let code = code.original_byte_slice();
    // only `0xef0100`: EIP-8151 rejects an EIP-7851 `0xef0101` (ECDSA-retired) account
    let delegation = code.len() == 23 && code.starts_with(&[0xef, 0x01, 0x00]);
    if code.is_empty() || delegation {
        return Ok(out);
    }
    // EIP-8151 (Bogota): code running as the account may have vouched for this signature in its
    // own transient storage; reading it is free
    let vouched = vouch && {
        let key = crate::precompiles::eip8151_vouch_key(evm.message_input(message));
        !evm.tload(&recovered, &Word::from_be_bytes(key.0)).is_zero()
    };
    Ok(if vouched {
        out
    } else {
        PrecompileOutput::new(Bytes::new())
    })
}

/// What a call with `gas_limit` gas to the precompile at `address` ends in on evm2, run as a
/// top-level call through [`XdcEvm2Precompiles`] (result cache included); `None` if the address is
/// not a precompile of `row`. The evm2 side of [`PrecompileRow::call`].
pub fn call(
    row: &PrecompileRow,
    address: &Address,
    input: &[u8],
    gas_limit: u64,
) -> Option<Outcome> {
    let precompiles = XdcEvm2Precompiles::new(row).ok()?;
    if !precompiles.contains(address) {
        return None;
    }
    // the fork only picks evm2's frame rules here; the precompile set is the row's. Osaka has no
    // EIP-8037 reservoir, so the whole limit is execution gas.
    let spec = SpecId::OSAKA;
    let mut evm = Evm::<XdcTypes>::new_with_execution_config(
        ExecutionConfig::for_spec_and_version(spec, Version::new(spec)),
        spec,
        Default::default(),
        ::evm2::ethereum::ethereum_tx_registry(spec),
        Db::new(EmptyDB::default()),
        precompiles,
    );
    let done = match evm.system_call(
        SystemTx::new(*address, Bytes::copy_from_slice(input)).with_gas_limit(gas_limit),
    ) {
        Ok(done) => done,
        Err(_) => return Some(Outcome::Fatal),
    };
    let r = done.result();
    Some(match r.stop {
        InstrStop::Return => Outcome::Success(r.tx_gas_used(), r.output.clone()),
        InstrStop::Revert => Outcome::Revert(r.tx_gas_used(), r.output.clone()),
        _ => Outcome::Halt,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn row() -> PrecompileRow {
        PrecompileRow {
            byzantium: true,
            istanbul: true,
            prague: false,
            osaka: false,
            modexp_eip2565: true,
            xdcx: true,
            ethereum_kzg: false,
            bogota: false,
            restricted_ecrecover: false,
            eip8151_base_2800: false,
            pq_devnet: false,
            pq_fixed_verify: false,
            pq_verify: false,
            pq_verify_extended: false,
        }
    }

    /// A result the revm engine cached is never handed to evm2, so `--exec.diff` compares two real
    /// runs.
    #[test]
    fn evm2_does_not_read_the_revm_cache_entries() {
        let sha = Address::with_last_byte(2);
        let input = b"evm2 cache isolation, unique to this test".to_vec();
        let junk = Bytes::from_static(b"not a sha256");
        result_cache::put(
            result_cache::Engine::Revm,
            row(),
            sha,
            Bytes::from(input.clone()),
            60,
            junk.clone(),
        );
        let got = call(&row(), &sha, &input, 1_000_000).unwrap();
        let want = row().call(&sha, &input, 1_000_000).unwrap();
        assert_eq!(got, want);
        assert!(!matches!(got, Outcome::Success(_, ref b) if *b == junk));
    }

    /// A cached result charges the cold gas, and a call short of that gas still fails.
    #[test]
    fn a_cache_hit_equals_the_cold_run() {
        let sha = Address::with_last_byte(2);
        let input = b"evm2 cache hit, unique to this test".repeat(3);
        let cold = call(&row(), &sha, &input, 1_000_000).unwrap();
        let (hits, _) = result_cache::stats();
        let warm = call(&row(), &sha, &input, 1_000_000).unwrap();
        assert!(result_cache::stats().0 > hits, "second call is a hit");
        assert_eq!(warm, cold);
        let Outcome::Success(gas, _) = cold else {
            panic!("sha256 succeeds")
        };
        assert_eq!(call(&row(), &sha, &input, gas - 1), Some(Outcome::Halt));
        assert_eq!(call(&row(), &sha, &input, gas), Some(cold));
    }

    /// XDCx precompiles execute but are not warm (geth `ActivePrecompiles`).
    #[test]
    fn xdcx_executes_but_is_not_warm() {
        let p = XdcEvm2Precompiles::new(&row()).unwrap();
        let mut warm = PrewarmSet::new();
        p.warm_addresses(&mut warm);
        for a in [
            XDCX_RING_VERIFIER,
            XDCX_BULLETPROOF,
            XDCX_LAST_PRICE,
            XDCX_EPOCH_PRICE,
        ] {
            assert!(p.contains(&a));
            assert!(!warm.is_warm(&a));
        }
        assert!(warm.is_warm(&Address::with_last_byte(9)));
    }

    /// Moves as revm's `apply_moves`; the shared row set is not changed.
    #[test]
    fn moves_follow_revm_and_do_not_leak() {
        let (ec, sha, to) = (
            Address::with_last_byte(1),
            Address::with_last_byte(2),
            Address::with_last_byte(0x77),
        );
        let mut p = XdcEvm2Precompiles::new(&row()).unwrap();
        assert_eq!(
            p.move_precompiles(&[(ec, to), (Address::with_last_byte(0x55), to)]),
            Err(MovePrecompileError::NotAPrecompile(
                Address::with_last_byte(0x55)
            ))
        );
        assert!(p.contains(&ec), "a refused move changes nothing");
        p.move_precompiles(&[(ec, to), (sha, sha)]).unwrap();
        assert!(p.contains(&to) && !p.contains(&ec) && !p.contains(&sha));
        assert_eq!(p.origin.get(&to), Some(&ec));
        let warm = p.warm();
        assert!(!warm.contains(&ec), "a moved source is not warm");
        assert!(warm.contains(&sha), "a stopped precompile stays warm");
        assert!(!warm.contains(&to), "the destination is cold until touched");
        let fresh = XdcEvm2Precompiles::new(&row()).unwrap();
        assert!(fresh.contains(&ec) && fresh.contains(&sha) && !fresh.contains(&to));
    }
}
