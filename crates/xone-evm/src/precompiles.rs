//! The precompile set per fork row.
//!
//! geth `core/vm/contracts.go:110-120` (`PrecompiledContractsXDCBerlin`, MODEXP without EIP-2565),
//! `:240-286` (selection), `core/vm/contracts_xdc.go:92-125` (Cancun, Prague) and `:144-206` (the
//! XDCx precompiles, present until `TIPXDCXMinerDisable`). The set is a pure function of the chain
//! spec and the block number; it does not read the revm `SpecId`.

use alloy_primitives::{Address, Bytes, U256};
use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine, G2Projective};
use ark_ec::{pairing::Pairing, AdditiveGroup, PrimeGroup};
use ark_ff::{BigInt, BigInteger, Field, MontFp, One, PrimeField, Zero};
use revm::{
    context_interface::{Cfg, ContextTr},
    handler::PrecompileProvider,
    interpreter::{CallInputs, Gas, InstructionResult, InterpreterResult},
    precompile::{
        blake2, bls12_381, bn254, call_eth_precompile, kzg_point_evaluation, modexp, secp256r1,
        u64_to_address, EthPrecompileOutput, EthPrecompileResult, Precompile, PrecompileHalt,
        PrecompileId, PrecompileOutput, PrecompileResult, PrecompileStatus, Precompiles,
    },
    primitives::AddressSet,
};
use std::collections::BTreeSet;
use xone_chainspec::ChainSpec;
/// Adapts the 0x1e and 0x28 precompiles of the LGPL-3.0-or-later component (which holds their
/// gas and outcome logic behind plain types) to revm's `PrecompileResult`.
#[cfg(not(xone_no_xdcx_privacy))]
mod xdcx {
    use super::{Bytes, PrecompileHalt, PrecompileOutput, PrecompileResult};
    #[cfg(test)]
    pub use xone_xdcx_precompiles::PRIVACY_GAS;
    use xone_xdcx_precompiles::{self as lgpl, Halt};

    fn adapt(r: Result<u64, Halt>, reservoir: u64) -> PrecompileResult {
        Ok(match r {
            Ok(gas) => PrecompileOutput::new(gas, Bytes::new(), reservoir),
            Err(Halt::OutOfGas) => PrecompileOutput::halt(PrecompileHalt::OutOfGas, reservoir),
            Err(Halt::Failed(e)) => {
                PrecompileOutput::halt(PrecompileHalt::Other(e.into()), reservoir)
            }
        })
    }

    /// The 0x1e precompile.
    pub fn ring_signature(input: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
        adapt(lgpl::ring_signature(input, gas_limit), reservoir)
    }

    /// The 0x28 precompile.
    pub fn bulletproof(input: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
        adapt(lgpl::bulletproof(input, gas_limit), reservoir)
    }
}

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

/// Calls to the devnet PQ verify precompiles by outcome, and the gas they charged
/// (`xone_evm_pq_verify_total`, `xone_evm_pq_verify_gas_total`). Feature `pq-devnet` only.
#[cfg(feature = "pq-devnet")]
pub use pq_devnet::counters as pq_verify_counters;

/// Label values of `outcome` in `xone_evm_pq_verify_total`, in the order of
/// [`pq_verify_counts`].
pub const PQ_VERIFY_OUTCOMES: [&str; 4] = ["valid", "invalid", "malformed", "out_of_gas"];

/// Per devnet PQ verify precompile: `(precompile, calls by PQ_VERIFY_OUTCOMES, gas charged)`.
/// `None` in a build without `pq-devnet`, so a scrape of such a build has no PQ verify family.
pub fn pq_verify_counts() -> Option<Vec<(&'static str, [u64; 4], u64)>> {
    #[cfg(feature = "pq-devnet")]
    {
        use pq_devnet::counters as c;
        Some(
            c::PRECOMPILES
                .iter()
                .enumerate()
                .map(|(p, n)| (*n, [0, 1, 2, 3].map(|o| c::calls(p, o)), c::gas(p)))
                .collect(),
        )
    }
    #[cfg(not(feature = "pq-devnet"))]
    None
}

/// One devnet PQ verify precompile as a node lists it ([`PrecompileRow::pq_verify_precompiles`]).
/// Input is `public key ++ signature ++ message`; gas is `base_gas + word_gas * ceil(msg / 32)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqVerifyPrecompile {
    pub name: &'static str,
    pub address: Address,
    /// The id of the scheme in `docs/pq/algorithm-ids.md`.
    pub scheme_id: u16,
    pub public_key: usize,
    pub signature: usize,
    pub base_gas: u64,
    pub word_gas: u64,
    /// The gas is a devnet figure, not a price for any public network.
    pub gas_is_placeholder: bool,
    /// The input layout of this precompile, as `eth_getPqPrecompiles` reports it in `input`.
    pub input: &'static str,
}

/// ML-DSA-65 (0x0113) and SLH-DSA-SHA2-128s (0x0115) verify at the Bor addresses, devnet only
/// (feature `pq-devnet`). Input `pk ++ sig ++ msg` with a message of any length, pure mode, empty
/// context (FIPS 204 / FIPS 205). Output is 32 bytes, 1 for a
/// valid signature and 0 for anything else, never a revert. Gas is a devnet placeholder until a
/// benchmark on producer-class hardware: ML-DSA-65 `16,000 + 6 / word` (7 Dec 2026 decision,
/// above the lab's ECRECOVER-rate estimate), SLH-DSA the lab's BEP-736 fixed 60,000 plus the same
/// per-word charge.
#[cfg(feature = "pq-devnet")]
pub use pq_devnet::{
    aggregate_gas as pq_devnet_aggregate_gas, scheme as pq_devnet_scheme,
    verify as pq_devnet_verify, verify_aggregate as pq_devnet_verify_aggregate,
    verify_gas as pq_devnet_verify_gas, AGGREGATE_BASE_GAS as PQ_AGGREGATE_BASE_GAS,
    SCHEMES as PQ_DEVNET_SCHEMES,
};

#[cfg(feature = "pq-devnet")]
pub(crate) mod pq_devnet {
    use super::{
        u64_to_address, Address, Bytes, PrecompileHalt, PrecompileOutput, PrecompileResult,
    };
    use ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature,
        VerifyingKey,
    };
    use xone_primitives::pq_aggregate::{verify_aggregate as check_aggregate, PqAggregate};
    use xone_primitives::pq_scheme::{
        PqReject, PqScheme, PqSchemeInfo, FALCON_1024, FALCON_512, ML_DSA_44, ML_DSA_65, ML_DSA_87,
        SLH_DSA_SHA2_128F, SLH_DSA_SHA2_128S, SLH_DSA_SHA2_192F, SLH_DSA_SHA2_192S,
        SLH_DSA_SHA2_256F, SLH_DSA_SHA2_256S, SLH_DSA_SHAKE_128F, SLH_DSA_SHAKE_128S,
        SLH_DSA_SHAKE_192F, SLH_DSA_SHAKE_192S, SLH_DSA_SHAKE_256F, SLH_DSA_SHAKE_256S,
        VERIFY_WORD_GAS,
    };

    pub const MLDSA65_ADDRESS: Address = u64_to_address(0x0113);
    pub const SLHDSA_ADDRESS: Address = u64_to_address(0x0115);
    /// ML-DSA-87 verify at the EIP-8051 address `VERIFY_MLDSA87` (provisional in the draft).
    pub const MLDSA87_ADDRESS: Address = u64_to_address(0x0026);
    /// Devnet fixed-layout ML-DSA-44 verify (`MLDSA44VERIFY`, BEP-736 layout) at 0x0114.
    /// 0x0101 is vacated and reserved for the XDPoS PQ v0.5 generic `PQ_VERIFY` precompile.
    pub const MLDSA44_ADDRESS: Address = u64_to_address(0x0114);
    /// Generic `PQ_VERIFY(schemeId, pk, msg, sig) -> bool` at 0x0101 (XDPoS PQ v0.5, devnet only).
    pub const PQ_VERIFY_ADDRESS: Address = u64_to_address(0x0101);
    /// Hard input cap for generic `PQ_VERIFY` at 0x0101: 24 KiB.
    pub const PQ_VERIFY_MAX_INPUT: usize = 24 * 1024;
    /// Extended input cap (64 KiB) for `0x0101` `PQ_VERIFY` from `pqVerifyExtendedBlock`,
    /// accommodating all FIPS 205 SLH-DSA parameter sets (up to 49,856-byte signatures + ABI).
    pub const PQ_VERIFY_MAX_INPUT_EXTENDED: usize = 64 * 1024;
    /// Flat reject gas for generic `PQ_VERIFY` on oversize, malformed ABI, or unknown scheme.
    pub const PQ_VERIFY_REJECT_GAS: u64 = 5_000;
    /// The message of both fixed layouts: exactly 32 bytes (a digest).
    pub const FIXED_MSG: usize = 32;
    const BASE_GAS: u64 = base_gas(&ML_DSA_65, false);
    const SLH_BASE_GAS: u64 = base_gas(&SLH_DSA_SHA2_128S, false);
    /// Charge of one aggregate verify on top of the verify gas of its entries: the commitment
    /// hashes and the decode.
    pub const AGGREGATE_BASE_GAS: u64 = 3_000;

    /// A verify precompile of this build: the one row the executor registers, on revm as on evm2.
    pub struct Verifier {
        pub name: &'static str,
        pub address: Address,
        pub info: &'static PqSchemeInfo,
        pub(super) run: revm::precompile::PrecompileFn,
    }

    impl Verifier {
        pub(super) fn listed(&self) -> super::PqVerifyPrecompile {
            super::PqVerifyPrecompile {
                name: self.name,
                address: self.address,
                scheme_id: self.info.id,
                public_key: self.info.public_key,
                signature: self.info.signature,
                base_gas: base_gas(self.info, false),
                word_gas: VERIFY_WORD_GAS,
                gas_is_placeholder: true,
                input: "publicKey || signature || message",
            }
        }
    }

    /// Every verify precompile, in address order. `build` registers these rows and nothing else.
    pub static VERIFIERS: [Verifier; 2] = [
        Verifier {
            name: "VERIFY_MLDSA65",
            address: MLDSA65_ADDRESS,
            info: &ML_DSA_65,
            run: mldsa65,
        },
        Verifier {
            name: "VERIFY_SLHDSA_SHA2_128S",
            address: SLHDSA_ADDRESS,
            info: &SLH_DSA_SHA2_128S,
            run: slhdsa_sha2_128s,
        },
    ];

    /// The fixed-layout verify precompiles, in address order: `build` registers these on a row
    /// with `pq_fixed_verify`. Input is exactly the layout of the draft; gas is the verify base gas
    /// of the scheme row, fixed, as both drafts charge.
    pub static FIXED_VERIFIERS: [Verifier; 2] = [
        Verifier {
            name: "VERIFY_MLDSA87",
            address: MLDSA87_ADDRESS,
            info: &ML_DSA_87,
            run: mldsa87,
        },
        Verifier {
            name: "MLDSA44VERIFY",
            address: MLDSA44_ADDRESS,
            info: &ML_DSA_44,
            run: mldsa44,
        },
    ];

    /// The base gas of a verify of `s`; `fixed` is the measured price of `pqFixedVerifyBlock`.
    pub(super) const fn base_gas(s: &PqSchemeInfo, fixed: bool) -> u64 {
        match s.base_gas_at(fixed) {
            Some(g) => g,
            None => 0,
        }
    }

    /// What a verify call found. Only the precompile counters tell them apart; the output is 1
    /// for `Valid` and 0 for both others.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Check {
        Valid,
        /// The key and signature decode and the signature does not verify.
        Invalid,
        /// The input is shorter than `pk ++ sig`, or the key or signature does not decode.
        Malformed,
    }

    impl From<Result<(), PqReject>> for Check {
        fn from(r: Result<(), PqReject>) -> Self {
            match r {
                Ok(()) => Check::Valid,
                Err(PqReject::Invalid) => Check::Invalid,
                Err(PqReject::Malformed) => Check::Malformed,
            }
        }
    }

    /// Pure ML-DSA (FIPS 204 Algorithm 3) with an empty context, for each parameter set.
    fn mldsa<P: MlDsaParams>(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), PqReject> {
        let (Ok(pk), Ok(sig)) = (
            EncodedVerifyingKey::<P>::try_from(pk),
            EncodedSignature::<P>::try_from(sig),
        ) else {
            return Err(PqReject::Malformed);
        };
        let vk = VerifyingKey::<P>::decode(&pk);
        match Signature::<P>::decode(&sig) {
            None => Err(PqReject::Malformed),
            Some(s) if vk.verify_with_context(msg, &[], &s) => Ok(()),
            Some(_) => Err(PqReject::Invalid),
        }
    }

    /// SLH-DSA (FIPS 205), pure mode, empty context, for the parameter set whose public key is
    /// `K` (`fips205::slh_dsa_*::PublicKey`): its key is `P` bytes and its signature `S`.
    fn slh<K, const P: usize, const S: usize>(
        pk: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), PqReject>
    where
        K: fips205::traits::SerDes<ByteArray = [u8; P]>
            + fips205::traits::Verifier<Signature = [u8; S]>,
    {
        let (Ok(pk), Ok(sig)) = (<[u8; P]>::try_from(pk), <[u8; S]>::try_from(sig)) else {
            return Err(PqReject::Malformed);
        };
        match K::try_from_bytes(pk) {
            Err(_) => Err(PqReject::Malformed),
            Ok(pk) if pk.verify(msg, &sig, &[]) => Ok(()),
            Ok(_) => Err(PqReject::Invalid),
        }
    }

    /// `slh` of one FIPS 205 parameter set, `$m` its module of `fips205`.
    macro_rules! slh_set {
        ($m:ident) => {
            slh::<fips205::$m::PublicKey, { fips205::$m::PK_LEN }, { fips205::$m::SIG_LEN }>
        };
    }

    /// A scheme's check of exact-size `pk`, `msg` and `sig`.
    type CheckFn = fn(&[u8], &[u8], &[u8]) -> Result<(), PqReject>;

    /// One verifier of this build: a row of `xone_primitives::pq_scheme::SCHEMES` and its check.
    pub struct DevnetScheme {
        info: &'static PqSchemeInfo,
        check: CheckFn,
    }

    impl PqScheme for DevnetScheme {
        fn info(&self) -> &'static PqSchemeInfo {
            self.info
        }

        /// The exact sizes of the row first, then the check.
        fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), PqReject> {
            if pk.len() != self.info.public_key || sig.len() != self.info.signature {
                return Err(PqReject::Malformed);
            }
            (self.check)(pk, msg, sig)
        }
    }

    /// Every scheme of the table with an EVM verifier. leanXMSS (`0x0006`) has none: it signs
    /// validator messages only, and its verifier is the profile lab's.
    pub static SCHEMES: [DevnetScheme; 17] = [
        DevnetScheme {
            info: &ML_DSA_65,
            check: mldsa::<MlDsa65>,
        },
        DevnetScheme {
            info: &ML_DSA_87,
            check: mldsa::<MlDsa87>,
        },
        DevnetScheme {
            info: &SLH_DSA_SHA2_128S,
            check: slh_set!(slh_dsa_sha2_128s),
        },
        DevnetScheme {
            info: &ML_DSA_44,
            check: mldsa::<MlDsa44>,
        },
        DevnetScheme {
            info: &FALCON_512,
            check: crate::pq_falcon::verify_512,
        },
        DevnetScheme {
            info: &FALCON_1024,
            check: crate::pq_falcon::verify_1024,
        },
        DevnetScheme {
            info: &SLH_DSA_SHA2_128F,
            check: slh_set!(slh_dsa_sha2_128f),
        },
        DevnetScheme {
            info: &SLH_DSA_SHA2_192S,
            check: slh_set!(slh_dsa_sha2_192s),
        },
        DevnetScheme {
            info: &SLH_DSA_SHA2_192F,
            check: slh_set!(slh_dsa_sha2_192f),
        },
        DevnetScheme {
            info: &SLH_DSA_SHA2_256S,
            check: slh_set!(slh_dsa_sha2_256s),
        },
        DevnetScheme {
            info: &SLH_DSA_SHA2_256F,
            check: slh_set!(slh_dsa_sha2_256f),
        },
        DevnetScheme {
            info: &SLH_DSA_SHAKE_128S,
            check: slh_set!(slh_dsa_shake_128s),
        },
        DevnetScheme {
            info: &SLH_DSA_SHAKE_128F,
            check: slh_set!(slh_dsa_shake_128f),
        },
        DevnetScheme {
            info: &SLH_DSA_SHAKE_192S,
            check: slh_set!(slh_dsa_shake_192s),
        },
        DevnetScheme {
            info: &SLH_DSA_SHAKE_192F,
            check: slh_set!(slh_dsa_shake_192f),
        },
        DevnetScheme {
            info: &SLH_DSA_SHAKE_256S,
            check: slh_set!(slh_dsa_shake_256s),
        },
        DevnetScheme {
            info: &SLH_DSA_SHAKE_256F,
            check: slh_set!(slh_dsa_shake_256f),
        },
    ];

    /// The verifier of `id`, or `None` for an id with no EVM verifier in this build.
    pub fn scheme(id: u16) -> Option<&'static dyn PqScheme> {
        SCHEMES
            .iter()
            .find(|s| s.info.id == id)
            .map(|s| -> &'static dyn PqScheme { s })
    }

    /// `pk ++ sig ++ msg` with the sizes of `info`, checked by `check`.
    fn split(input: &[u8], info: &PqSchemeInfo, check: CheckFn) -> Check {
        if input.len() < info.public_key + info.signature {
            return Check::Malformed;
        }
        let (pk, rest) = input.split_at(info.public_key);
        let (sig, msg) = rest.split_at(info.signature);
        check(pk, msg, sig).into()
    }

    fn check(input: &[u8]) -> Check {
        split(input, &ML_DSA_65, mldsa::<MlDsa65>)
    }

    fn slh_check(input: &[u8]) -> Check {
        split(input, &SLH_DSA_SHA2_128S, slh_set!(slh_dsa_sha2_128s))
    }

    /// EIP-8051 `VERIFY_MLDSA87`: exactly `msg(32) ++ sig ++ pk`; any other length is malformed.
    fn eip8051_check(input: &[u8]) -> Check {
        if input.len() != FIXED_MSG + ML_DSA_87.signature + ML_DSA_87.public_key {
            return Check::Malformed;
        }
        let (msg, rest) = input.split_at(FIXED_MSG);
        let (sig, pk) = rest.split_at(ML_DSA_87.signature);
        mldsa::<MlDsa87>(pk, msg, sig).into()
    }

    /// BEP-736 `MLDSA44VERIFY`: exactly `pk ++ msg(32) ++ sig`; any other length is malformed.
    fn bep736_check(input: &[u8]) -> Check {
        if input.len() != ML_DSA_44.public_key + FIXED_MSG + ML_DSA_44.signature {
            return Check::Malformed;
        }
        let (pk, rest) = input.split_at(ML_DSA_44.public_key);
        let (msg, sig) = rest.split_at(FIXED_MSG);
        mldsa::<MlDsa44>(pk, msg, sig).into()
    }

    /// Per-precompile call counters. Each call the EVM makes to 0x0113, 0x0115, 0x0026 or 0x0114 (a block, an
    /// `eth_call`, a gas estimate or a trace alike) moves exactly one outcome by one: `out_of_gas`
    /// when the charge is above the gas the call was given (checked first, before any decode),
    /// else `malformed`, `invalid` or `valid` from the verify. Gas adds the charge of every call
    /// that did not run out of gas. Counting changes no output and no gas.
    pub mod counters {
        use super::Check;
        use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

        /// Label values of `precompile`: 0x0113, 0x0115, 0x0026, 0x0114 and 0x0101.
        pub const PRECOMPILES: [&str; 5] =
            ["mldsa65", "slhdsa", "mldsa87", "mldsa44", "pq_verify_0101"];
        /// Label values of `outcome`.
        pub const OUTCOMES: [&str; 4] = crate::precompiles::PQ_VERIFY_OUTCOMES;
        const OOG: usize = 3;

        static CALLS: [[AtomicU64; OUTCOMES.len()]; PRECOMPILES.len()] =
            [const { [const { AtomicU64::new(0) }; OUTCOMES.len()] }; PRECOMPILES.len()];
        static GAS: [AtomicU64; PRECOMPILES.len()] =
            [const { AtomicU64::new(0) }; PRECOMPILES.len()];

        /// Calls of `PRECOMPILES[p]` that ended as `OUTCOMES[o]`; 0 for an index out of range.
        pub fn calls(p: usize, o: usize) -> u64 {
            CALLS
                .get(p)
                .and_then(|r| r.get(o))
                .map_or(0, |c| c.load(Relaxed))
        }

        /// Gas charged by `PRECOMPILES[p]`; 0 for an index out of range.
        pub fn gas(p: usize) -> u64 {
            GAS.get(p).map_or(0, |c| c.load(Relaxed))
        }

        pub(super) fn out_of_gas(p: usize) {
            CALLS[p][OOG].fetch_add(1, Relaxed);
        }

        pub(super) fn ran(p: usize, c: Check, gas: u64) {
            let o = match c {
                Check::Valid => 0,
                Check::Invalid => 1,
                Check::Malformed => 2,
            };
            CALLS[p][o].fetch_add(1, Relaxed);
            GAS[p].fetch_add(gas, Relaxed);
        }
    }

    /// Charge `base + 6 * ceil(msg / 32)` first (a shortfall halts), then answer 1 or 0.
    /// `p` is the index into [`counters::PRECOMPILES`].
    fn run(
        input: &[u8],
        (base, fixed): (u64, usize),
        (gas_limit, reservoir): (u64, u64),
        (p, check): (usize, fn(&[u8]) -> Check),
    ) -> PrecompileResult {
        let msg = u64::try_from(input.len().saturating_sub(fixed)).unwrap_or(u64::MAX);
        let gas = base.saturating_add(VERIFY_WORD_GAS.saturating_mul(msg.div_ceil(32)));
        charge(input, gas, (gas_limit, reservoir), (p, check))
    }

    /// Charge `gas` first (a shortfall halts), then answer 1 or 0.
    fn charge(
        input: &[u8],
        gas: u64,
        (gas_limit, reservoir): (u64, u64),
        (p, check): (usize, fn(&[u8]) -> Check),
    ) -> PrecompileResult {
        if gas > gas_limit {
            counters::out_of_gas(p);
            return Ok(PrecompileOutput::halt(PrecompileHalt::OutOfGas, reservoir));
        }
        let c = check(input);
        counters::ran(p, c, gas);
        let mut out = vec![0u8; 32];
        out[31] = u8::from(c == Check::Valid);
        Ok(PrecompileOutput::new(gas, Bytes::from(out), reservoir))
    }

    /// EIP-8051 `VERIFY_MLDSA87` at 0x0026: fixed gas, the measured verify base gas of `ML_DSA_87`.
    pub fn mldsa87(input: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
        charge(
            input,
            base_gas(&ML_DSA_87, true),
            (gas_limit, reservoir),
            (2, eip8051_check),
        )
    }

    /// Fixed-layout `MLDSA44VERIFY` (BEP-736 layout) at 0x0114: fixed gas, the measured verify base gas of `ML_DSA_44`.
    pub fn mldsa44(input: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
        charge(
            input,
            base_gas(&ML_DSA_44, true),
            (gas_limit, reservoir),
            (3, bep736_check),
        )
    }

    /// Base accept gas for schemes supported by generic `PQ_VERIFY` at 0x0101.
    /// Unknown schemes return `None` and reject at 5,000 gas. leanXMSS (`0x0006`) costs the
    /// 25,000 devnet placeholder of the v0.5 params spec (section 1.3), until a measured row.
    fn pq_verify_base_gas(id: u16, extended: bool) -> Option<u64> {
        match id {
            0x0002 => Some(base_gas(&ML_DSA_65, true)),
            0x0003 => Some(base_gas(&ML_DSA_87, true)),
            0x0004 => Some(base_gas(&SLH_DSA_SHA2_128S, true)),
            LEANXMSS_SCHEME_ID => Some(LEANXMSS_BASE_GAS),
            0x0008 => Some(base_gas(&ML_DSA_44, true)),
            0x0009..=0x0015 if extended => scheme(id).map(|s| base_gas(s.info(), true)),
            LEANXMSS_160_SCHEME_ID if extended => Some(LEANXMSS_160_BASE_GAS),
            _ => None,
        }
    }

    /// leanXMSS-Keccak256-2L16, the hot `candidate_pq` devnet profile.
    const LEANXMSS_SCHEME_ID: u16 = 0x0006;
    /// Base accept gas of `0x0006` at 0x0101: the 25,000 devnet placeholder (preserved pre-fork).
    const LEANXMSS_BASE_GAS: u64 = 25_000;
    /// leanXMSS-Keccak256-160 (`leanEthereum/leanVM#1182`), signable hot validator profile.
    const LEANXMSS_160_SCHEME_ID: u16 = 0x0016;
    /// Measured 0x0101 base accept gas of `0x0016`: 7.6 us/verify vs 36.8 us ECRECOVER (623 gas),
    /// floored at `PQ_VERIFY_REJECT_GAS` (5,000) so accept is never cheaper than reject.
    const LEANXMSS_160_BASE_GAS: u64 = 5_000;

    /// Whether `scheme_id` verifies `pk`, `msg` and `sig` at 0x0101. leanXMSS (`0x0006`) has its
    /// own verify-only path here and stays out of the devnet scheme table, so the type `0x50` verify and the
    /// aggregate verify still refuse it. Side-channel note: every input is public calldata.
    fn verify_0101(scheme_id: u16, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        if scheme_id == LEANXMSS_SCHEME_ID {
            return crate::pq_leanxmss::verify(pk, msg, sig);
        }
        if scheme_id == LEANXMSS_160_SCHEME_ID {
            return crate::pq_leanxmss_160::verify(pk, msg, sig);
        }
        verify(scheme_id, pk, msg, sig)
    }

    fn read_abi_usize(word: &[u8]) -> Option<usize> {
        if word.len() != 32 || word[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&word[24..32]);
        usize::try_from(u64::from_be_bytes(buf)).ok()
    }

    fn read_abi_bytes<'a>(input: &'a [u8], offset_word: &[u8]) -> Option<&'a [u8]> {
        let off = read_abi_usize(offset_word)?;
        if off < 128 || off % 32 != 0 {
            return None;
        }
        let len_end = off.checked_add(32)?;
        let len_word = input.get(off..len_end)?;
        let len = read_abi_usize(len_word)?;
        let data_end = len_end.checked_add(len)?;
        let padded = len.checked_next_multiple_of(32)?;
        let pad_end = len_end.checked_add(padded)?;
        let slice = input.get(len_end..data_end)?;
        let pad = input.get(data_end..pad_end)?;
        if pad.iter().any(|&b| b != 0) {
            return None;
        }
        Some(slice)
    }

    struct PqVerifyCall<'a> {
        scheme_id: u16,
        pk: &'a [u8],
        msg: &'a [u8],
        sig: &'a [u8],
    }

    /// Canonical Solidity ABI decode of `(uint256 schemeId, bytes pk, bytes msg, bytes sig)`.
    fn decode_pq_verify_abi(input: &[u8], max_input: usize) -> Option<PqVerifyCall<'_>> {
        if input.len() > max_input || input.len() < 128 {
            return None;
        }
        let id_word = input.get(0..32)?;
        if id_word[..30].iter().any(|&b| b != 0) {
            return None;
        }
        let scheme_id = u16::from_be_bytes([id_word[30], id_word[31]]);
        let pk = read_abi_bytes(input, input.get(32..64)?)?;
        let msg = read_abi_bytes(input, input.get(64..96)?)?;
        let sig = read_abi_bytes(input, input.get(96..128)?)?;
        Some(PqVerifyCall {
            scheme_id,
            pk,
            msg,
            sig,
        })
    }

    fn word_out(valid: bool) -> Bytes {
        let mut out = vec![0u8; 32];
        out[31] = u8::from(valid);
        Bytes::from(out)
    }

    /// Generic `PQ_VERIFY(schemeId, pk, msg, sig) -> bool` at 0x0101 (XDPoS PQ v0.5, devnet only).
    /// Side-channel note: all inputs are public on-chain calldata; no secret state is handled here.
    fn run_pq_verify_0101(
        input: &[u8],
        gas_limit: u64,
        reservoir: u64,
        extended: bool,
    ) -> PrecompileResult {
        const P: usize = 4;
        let max_input = if extended {
            PQ_VERIFY_MAX_INPUT_EXTENDED
        } else {
            PQ_VERIFY_MAX_INPUT
        };
        if PQ_VERIFY_REJECT_GAS > gas_limit {
            counters::out_of_gas(P);
            return Ok(PrecompileOutput::halt(PrecompileHalt::OutOfGas, reservoir));
        }
        let Some(PqVerifyCall {
            scheme_id,
            pk,
            msg,
            sig,
        }) = decode_pq_verify_abi(input, max_input)
        else {
            counters::ran(P, Check::Malformed, PQ_VERIFY_REJECT_GAS);
            return Ok(PrecompileOutput::new(
                PQ_VERIFY_REJECT_GAS,
                word_out(false),
                reservoir,
            ));
        };
        let Some(base) = pq_verify_base_gas(scheme_id, extended) else {
            counters::ran(P, Check::Malformed, PQ_VERIFY_REJECT_GAS);
            return Ok(PrecompileOutput::new(
                PQ_VERIFY_REJECT_GAS,
                word_out(false),
                reservoir,
            ));
        };
        let msg_words = u64::try_from(msg.len()).unwrap_or(u64::MAX).div_ceil(32);
        let gas = base.saturating_add(VERIFY_WORD_GAS.saturating_mul(msg_words));
        if gas > gas_limit {
            counters::out_of_gas(P);
            return Ok(PrecompileOutput::halt(PrecompileHalt::OutOfGas, reservoir));
        }
        let valid = verify_0101(scheme_id, pk, msg, sig);
        counters::ran(P, if valid { Check::Valid } else { Check::Invalid }, gas);
        Ok(PrecompileOutput::new(gas, word_out(valid), reservoir))
    }

    pub fn pq_verify_0101(input: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
        run_pq_verify_0101(input, gas_limit, reservoir, false)
    }

    /// Extended `0x0101` `PQ_VERIFY` from `pqVerifyExtendedBlock`: 64 KiB cap + `0x0009..=0x0015`.
    pub fn pq_verify_0101_extended(
        input: &[u8],
        gas_limit: u64,
        reservoir: u64,
    ) -> PrecompileResult {
        run_pq_verify_0101(input, gas_limit, reservoir, true)
    }

    pub fn mldsa65(input: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
        run(
            input,
            (BASE_GAS, ML_DSA_65.public_key + ML_DSA_65.signature),
            (gas_limit, reservoir),
            (0, check),
        )
    }

    /// The PQ part of a devnet type `0x50` transaction: pure mode, empty context, the same check
    /// as the precompiles, for every scheme of [`SCHEMES`]; any other id fails.
    pub fn verify(alg: u16, key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        scheme(alg).is_some_and(|s| s.verify(key, msg, sig).is_ok())
    }

    /// What a verify of `alg` costs for a `msg_len`-byte message, `base + 6 * ceil(msg / 32)`
    /// (`PqSchemeInfo::verify_gas_at`): the verify part of a type `0x50` transaction's intrinsic
    /// gas. `fixed` is `XdcRules::pq_fixed_verify`: the measured base of ML-DSA-87 and ML-DSA-44
    /// from `pqFixedVerifyBlock`, the placeholder before it. 0 for an id [`verify`] refuses.
    pub fn verify_gas(alg: u16, msg_len: usize, fixed: bool) -> u64 {
        scheme(alg)
            .and_then(|s| s.info().verify_gas_at(msg_len, fixed))
            .unwrap_or(0)
    }

    /// The gas of a `PqAggregate` bundle in its wire format, without a verify:
    /// `AGGREGATE_BASE_GAS + 6 * ceil(len / 32)` plus the verify gas of every entry. A bundle that
    /// does not decode, or that has an entry with no verifier, costs the first two parts. A caller
    /// (a later precompile) charges this and refuses on gas before [`verify_aggregate`] runs up to
    /// 128 verifies. `fixed` is `XdcRules::pq_fixed_verify` of the block: an ML-DSA-87 or ML-DSA-44
    /// entry costs the measured base from `pqFixedVerifyBlock` and the placeholder before it.
    pub fn aggregate_gas(input: &[u8], fixed: bool) -> u64 {
        price(input, PqAggregate::decode(input).ok().as_ref(), fixed)
    }

    fn price(input: &[u8], agg: Option<&PqAggregate>, fixed: bool) -> u64 {
        let words = u64::try_from(input.len().div_ceil(32)).unwrap_or(u64::MAX);
        let base = AGGREGATE_BASE_GAS.saturating_add(6u64.saturating_mul(words));
        agg.and_then(|agg| agg.verify_gas(fixed))
            .map_or(base, |entries| base.saturating_add(entries))
    }

    /// Verify of a `PqAggregate` bundle in its wire format, every entry with the verifier of its
    /// scheme in [`SCHEMES`] (every id of this build is active on a devnet). Returns
    /// [`aggregate_gas`] and whether the bundle verifies. It verifies before it returns the gas, so
    /// a caller with a gas limit must charge [`aggregate_gas`] first and call this only when the
    /// gas is paid. Not at a precompile address: one needs an address and an activation row.
    pub fn verify_aggregate(input: &[u8], fixed: bool) -> (u64, bool) {
        let agg = PqAggregate::decode(input).ok();
        let gas = price(input, agg.as_ref(), fixed);
        let ok = agg
            .is_some_and(|agg| check_aggregate(&agg, &scheme, &|id| scheme(id).is_some()).is_ok());
        (gas, ok)
    }

    pub fn slhdsa_sha2_128s(input: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
        run(
            input,
            (
                SLH_BASE_GAS,
                SLH_DSA_SHA2_128S.public_key + SLH_DSA_SHA2_128S.signature,
            ),
            (gas_limit, reservoir),
            (1, slh_check),
        )
    }
}

use crate::spec::XdcRules;

pub(crate) const XDCX_RING_VERIFIER: Address = u64_to_address(0x1e);
pub(crate) const XDCX_BULLETPROOF: Address = u64_to_address(0x28);
pub(crate) const XDCX_LAST_PRICE: Address = u64_to_address(0x29);
pub(crate) const XDCX_EPOCH_PRICE: Address = u64_to_address(0x2a);
const KZG_POINT_EVALUATION: Address = u64_to_address(0x0a);
const MODEXP: Address = u64_to_address(0x05);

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

/// The BN254 inversions PLONK verifiers send to modexp: `base^(p-2) mod p` with `p` the
/// BN254 scalar or base modulus and 32-byte lengths is a field inverse (Fermat), computed here
/// instead of as a 254-bit exponentiation. Same gas function, output and halts as revm's
/// `run_inner` for these inputs (tests: `mod modexp_fast` below); any other input goes to revm.
fn bn254_inverse(
    input: &[u8],
    gas_limit: u64,
    calc_gas: fn(u64, u64, u64, &U256) -> u64,
) -> Option<EthPrecompileResult> {
    fn inv<F: PrimeField>(base: &[u8]) -> Vec<u8> {
        F::from_be_bytes_mod_order(base)
            .inverse()
            .map_or_else(|| vec![0; 32], |x| x.into_bigint().to_bytes_be())
    }
    let mut len32 = [0u8; 96];
    (len32[31], len32[63], len32[95]) = (32, 32, 32);
    if input.get(..96)? != len32.as_slice() {
        return None;
    }
    let (base, exp, m) = (
        input.get(96..128)?,
        input.get(128..160)?,
        input.get(160..192)?,
    );
    let (exp, m) = (U256::from_be_slice(exp), U256::from_be_slice(m));
    let out = if m == U256::from_limbs(Fr::MODULUS.0) && exp == m - U256::from(2) {
        inv::<Fr>(base)
    } else if m == U256::from_limbs(Fq::MODULUS.0) && exp == m - U256::from(2) {
        inv::<Fq>(base)
    } else {
        return None;
    };
    let gas = calc_gas(32, 32, 32, &exp);
    // revm's minimum-gas check is implied: each gas function already floors at that minimum.
    if gas > gas_limit {
        return Some(Err(PrecompileHalt::OutOfGas));
    }
    Some(Ok(EthPrecompileOutput::new(gas, out.into())))
}

fn modexp_byzantium(input: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
    Ok(call_eth_precompile(
        |i, g| {
            bn254_inverse(i, g, modexp::byzantium_gas_calc)
                .unwrap_or_else(|| modexp::byzantium_run(i, g))
        },
        input,
        gas_limit,
        reservoir,
    ))
}

fn modexp_berlin(input: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
    Ok(call_eth_precompile(
        |i, g| {
            bn254_inverse(i, g, modexp::berlin_gas_calc).unwrap_or_else(|| modexp::berlin_run(i, g))
        },
        input,
        gas_limit,
        reservoir,
    ))
}

fn modexp_osaka(input: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
    Ok(call_eth_precompile(
        |i, g| {
            bn254_inverse(i, g, modexp::osaka_gas_calc).unwrap_or_else(|| modexp::osaka_run(i, g))
        },
        input,
        gas_limit,
        reservoir,
    ))
}

/// G2 membership for a point on the twist, with the test of Dai, Lin, Zhao and Zhou
/// (eprint 2022/348; evm2#694): `[x+1]P + psi([x]P) + psi^2([x]P) == psi^3([2x]P)` instead of
/// ark-bn254's `[6x^2]P == psi(P)` (one 63-bit multiplication instead of a 127-bit one). Same
/// answer on every curve point (tests: `mod bn254_pair_fast` below).
fn bn254_g2_in_subgroup(p: &G2Affine) -> bool {
    /// BN254 curve parameter x.
    const X: u64 = 4_965_661_367_192_848_881;
    /// psi coefficients (u+9)^((p-1)/3) and (u+9)^((p-1)/2), ark-bn254 `g2.rs`.
    const PSI_X: Fq2 = Fq2::new(
        MontFp!("21575463638280843010398324269430826099269044274347216827212613867836435027261"),
        MontFp!("10307601595873709700152284273816112264069230130616436755625194854815875713954"),
    );
    const PSI_Y: Fq2 = Fq2::new(
        MontFp!("2821565182194536844548159561693502659359617185244120367078079554186484126554"),
        MontFp!("3505843767911556378687030309984248845540243509899259641013678093033130930403"),
    );
    fn psi(mut q: G2Projective) -> G2Projective {
        q.x.frobenius_map_in_place(1);
        q.y.frobenius_map_in_place(1);
        q.z.frobenius_map_in_place(1);
        q.x *= PSI_X;
        q.y *= PSI_Y;
        q
    }
    let p = G2Projective::from(*p);
    let xp = p.mul_bigint([X]);
    xp + p + psi(xp) + psi(psi(xp)) == psi(psi(psi(xp.double())))
}

/// The pairing check of 0x08 when every pair decodes (canonical field elements, points on the
/// curve and in their subgroups, (0,0) as infinity); `None` sends the input to revm, which then
/// returns its own halt. Pairs with an infinity are skipped and an empty product is 1, as revm.
pub(crate) fn bn254_pairing(input: &[u8]) -> Option<bool> {
    fn fq(b: &[u8]) -> Option<Fq> {
        Fq::from_bigint(BigInt(U256::from_be_slice(b).into_limbs()))
    }
    if !input.len().is_multiple_of(192) {
        return None;
    }
    let (mut g1s, mut g2s) = (Vec::new(), Vec::new());
    for pair in input.as_chunks::<192>().0 {
        let w = pair
            .as_chunks::<32>()
            .0
            .iter()
            .map(|c| fq(c))
            .collect::<Option<Vec<_>>>()?;
        let g1 = G1Affine::new_unchecked(w[0], w[1]);
        let g2 = G2Affine::new_unchecked(Fq2::new(w[3], w[2]), Fq2::new(w[5], w[4]));
        let g1_inf = w[..2].iter().all(Zero::is_zero);
        let g2_inf = w[2..].iter().all(Zero::is_zero);
        // G1 = E(Fq) (cofactor 1): on the curve is in the subgroup.
        let g1_ok = g1_inf || g1.is_on_curve();
        let g2_ok = g2_inf || g2.is_on_curve() && bn254_g2_in_subgroup(&g2);
        (g1_ok && g2_ok).then_some(())?;
        if !g1_inf && !g2_inf {
            g1s.push(g1);
            g2s.push(g2);
        }
    }
    Some(g1s.is_empty() || Bn254::multi_pairing(g1s, g2s).0.is_one())
}

/// 0x08 with the cheaper G2 subgroup check. Gas is revm's formula; out of gas, a bad
/// length and every point revm would refuse go to `bn254::run_pair`, so halts are unchanged.
fn bn254_pair(input: &[u8], per_pair: u64, base: u64, gas_limit: u64) -> EthPrecompileResult {
    let pairs = u64::try_from(input.len() / 192).unwrap_or(u64::MAX);
    let gas = pairs.saturating_mul(per_pair).saturating_add(base);
    match (gas <= gas_limit).then(|| bn254_pairing(input)).flatten() {
        Some(ok) => {
            let mut out = [0u8; 32];
            out[31] = ok.into();
            Ok(EthPrecompileOutput::new(gas, out.to_vec().into()))
        }
        None => bn254::run_pair(input, per_pair, base, gas_limit),
    }
}

fn bn254_pair_byzantium(input: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
    Ok(call_eth_precompile(
        |i, g| {
            bn254_pair(
                i,
                bn254::pair::BYZANTIUM_PAIR_PER_POINT,
                bn254::pair::BYZANTIUM_PAIR_BASE,
                g,
            )
        },
        input,
        gas_limit,
        reservoir,
    ))
}

fn bn254_pair_istanbul(input: &[u8], gas_limit: u64, reservoir: u64) -> PrecompileResult {
    Ok(call_eth_precompile(
        |i, g| {
            bn254_pair(
                i,
                bn254::pair::ISTANBUL_PAIR_PER_POINT,
                bn254::pair::ISTANBUL_PAIR_BASE,
                g,
            )
        },
        input,
        gas_limit,
        reservoir,
    ))
}

/// BLS12-381 scalar field order r.
const BLS_R: U256 = U256::from_limbs([
    0xffff_ffff_0000_0001,
    0x53bd_a402_fffe_5bfe,
    0x3339_d808_09a1_d805,
    0x73ed_a753_299d_7d48,
]);

/// blst multiplies one point by a scalar on its fast endomorphism path only when the scalar is
/// below r (blst `e1.c` `check_mod_256`); revm sends a single pair there with the raw 256-bit
/// scalar. When exactly one pair has a non-zero scalar, reduce that scalar mod r: same group
/// element (the points are in the subgroup), 1.8x to 1.9x faster for scalars >= r. With k >= 2
/// revm uses Pippenger at a fixed 256 bits, where reduction gains nothing, so those calls pass
/// through. Gas and errors come from revm on the same length, so they do not change.
fn reduce_lone_scalar(input: &[u8], pair: usize) -> Option<Vec<u8>> {
    if input.is_empty() || !input.len().is_multiple_of(pair) {
        return None;
    }
    let point = pair - 32;
    let mut lone = None;
    for (i, c) in input.chunks_exact(pair).enumerate() {
        if c.get(point..)?.iter().any(|b| *b != 0) {
            if lone.is_some() {
                return None;
            }
            lone = Some(i);
        }
    }
    let at = lone? * pair + point;
    let k = U256::from_be_slice(input.get(at..at + 32)?);
    if k < BLS_R {
        return None;
    }
    let mut v = input.to_vec();
    v.get_mut(at..at + 32)?
        .copy_from_slice(&(k % BLS_R).to_be_bytes::<32>());
    Some(v)
}

fn g1_msm_reduced(input: &[u8], gas: u64, reservoir: u64) -> PrecompileResult {
    let v = reduce_lone_scalar(input, 160);
    bls12_381::g1_msm::PRECOMPILE.execute(v.as_deref().unwrap_or(input), gas, reservoir)
}

fn g2_msm_reduced(input: &[u8], gas: u64, reservoir: u64) -> PrecompileResult {
    let v = reduce_lone_scalar(input, 288);
    bls12_381::g2_msm::PRECOMPILE.execute(v.as_deref().unwrap_or(input), gas, reservoir)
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
    /// The same EIP-8151 restriction under XDC rules (devnet row `restrictedEcrecoverBlock`),
    /// with the EIP-2929 cold access price.
    pub restricted_ecrecover: bool,
    /// The EIP-8151 ECRECOVER base is 2,800, not 3,000 ([`crate::spec::XdcRules::eip8151_base_2800`]);
    /// only with [`Self::bogota`].
    pub eip8151_base_2800: bool,
    /// Devnet only (feature `pq-devnet`): ML-DSA-65 verify at 0x0113 and
    /// SLH-DSA-SHA2-128s verify at 0x0115. `row()` sets it from block `ChainSpec::pq_block` on
    /// never on a named network (mainnet, Apothem, Ethereum) and set only by a custom
    /// devnet genesis; a build without the feature ignores it. Decision record: `docs/pq/precompile-devnet.md`.
    pub pq_devnet: bool,
    /// Devnet only (feature `pq-devnet`): ML-DSA-87 verify at 0x0026 in the EIP-8051 layout and
    /// ML-DSA-44 verify at 0x0114 in the BEP-736 layout (0x0101 is reserved for generic `PQ_VERIFY`). `row()` sets it from `XdcRules::pq_fixed_verify`
    /// (genesis row `pqFixedVerifyBlock`, which needs `pqTxBlock`) on a row with `pq_devnet`. A chain
    /// without the row, QNet (chain 5051) included, never has these. Decision record:
    /// `docs/pq/precompile-devnet.md` ("Fixed-layout verifiers").
    pub pq_fixed_verify: bool,
    /// Devnet only (feature `pq-devnet`): generic `PQ_VERIFY(schemeId, pk, msg, sig) -> bool`
    /// at 0x0101 (`XdcRules::pq_verify`, genesis key `pqVerifyBlock`). Never active on named networks.
    pub pq_verify: bool,
    /// Extended `0x0101` `PQ_VERIFY` (`0x0009..=0x0015` and 64 KiB cap) from `pqVerifyExtendedBlock`.
    pub pq_verify_extended: bool,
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
        restricted_ecrecover: rules.restricted_ecrecover,
        eip8151_base_2800: rules.bogota && rules.eip8151_base_2800,
        pq_devnet: spec.pq_block.is_active(n),
        pq_fixed_verify: spec.pq_block.is_active(n) && rules.pq_fixed_verify,
        pq_verify: rules.pq_verify,
        pq_verify_extended: rules.pq_verify_extended,
    }
}

impl PrecompileRow {
    /// The cold access price of the account ECRECOVER recovers when EIP-8151 applies: 3,000 on
    /// Bogota (EIP-8038), 2,600 on an XDC `restrictedEcrecoverBlock` row (EIP-2929). `None`: plain
    /// ECRECOVER.
    pub fn eip8151_cold(&self) -> Option<u64> {
        if self.bogota {
            Some(3_000)
        } else if self.restricted_ecrecover {
            Some(2_600)
        } else {
            None
        }
    }

    /// What the EIP-8151 ECRECOVER takes off the stock 3,000 base: 200 (`3000 - 2 * WARM_ACCESS`) on
    /// a row with [`Self::eip8151_base_2800`], else 0. The stock precompile runs with this much more
    /// gas and the result is charged that much less, so a call halts exactly when it has less than
    /// 2,800.
    pub fn ecrecover_discount(&self) -> u64 {
        if self.bogota && self.eip8151_base_2800 {
            200
        } else {
            0
        }
    }

    fn build(&self) -> Precompiles {
        let mut p = Precompiles::homestead().clone();
        if self.byzantium {
            p.extend([
                Precompile::new(
                    PrecompileId::ModExp,
                    MODEXP,
                    if self.modexp_eip2565 {
                        modexp_berlin
                    } else {
                        modexp_byzantium
                    },
                ),
                bn254::add::BYZANTIUM,
                bn254::mul::BYZANTIUM,
                Precompile::new(
                    PrecompileId::Bn254Pairing,
                    bn254::pair::ADDRESS,
                    bn254_pair_byzantium,
                ),
            ]);
        }
        if self.istanbul {
            p.extend([
                bn254::add::ISTANBUL,
                bn254::mul::ISTANBUL,
                Precompile::new(
                    PrecompileId::Bn254Pairing,
                    bn254::pair::ADDRESS,
                    bn254_pair_istanbul,
                ),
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
            p.extend(bls12_381::precompiles().map(|pc| {
                if *pc.id() == PrecompileId::Bls12G1Msm {
                    Precompile::new(PrecompileId::Bls12G1Msm, *pc.address(), g1_msm_reduced)
                } else if *pc.id() == PrecompileId::Bls12G2Msm {
                    Precompile::new(PrecompileId::Bls12G2Msm, *pc.address(), g2_msm_reduced)
                } else {
                    pc
                }
            }));
        }
        if self.osaka {
            p.extend([
                Precompile::new(PrecompileId::ModExp, MODEXP, modexp_osaka),
                secp256r1::P256VERIFY_OSAKA,
            ]);
        }
        if self.xdcx {
            p.extend([
                custom("RING_SIG_VERIFY", XDCX_RING_VERIFIER, xdcx::ring_signature),
                custom("BULLET_PROOF_VERIFY", XDCX_BULLETPROOF, xdcx::bulletproof),
                custom("XDCX_LAST_PRICE", XDCX_LAST_PRICE, xdcx_price),
                custom("XDCX_EPOCH_PRICE", XDCX_EPOCH_PRICE, xdcx_price),
            ]);
        }
        #[cfg(feature = "pq-devnet")]
        if self.pq_devnet {
            p.extend(
                pq_devnet::VERIFIERS
                    .iter()
                    .map(|v| custom(v.name, v.address, v.run)),
            );
        }
        #[cfg(feature = "pq-devnet")]
        if self.pq_fixed_verify {
            p.extend(
                pq_devnet::FIXED_VERIFIERS
                    .iter()
                    .map(|v| custom(v.name, v.address, v.run)),
            );
        }
        #[cfg(feature = "pq-devnet")]
        if self.pq_verify {
            let f = if self.pq_verify_extended {
                pq_devnet::pq_verify_0101_extended
            } else {
                pq_devnet::pq_verify_0101
            };
            p.extend([custom("PQ_VERIFY", pq_devnet::PQ_VERIFY_ADDRESS, f)]);
        }
        p
    }

    /// Addresses a call runs as precompiles: the key set of geth `ActivePrecompiledContracts`.
    pub fn executing(&self) -> BTreeSet<Address> {
        self.build().addresses().copied().collect()
    }

    /// The PQ verify precompiles a call finds in this row, from the tables `build` registers, in
    /// address order: 0x0026 and 0x0114 with `pq_fixed_verify`, 0x0101 with `pq_verify`, and
    /// 0x0113 and 0x0115 with the row flag `pq_devnet`. Empty in a build without feature `pq-devnet`.
    pub fn pq_verify_precompiles(&self) -> Vec<PqVerifyPrecompile> {
        #[cfg(feature = "pq-devnet")]
        {
            let mut out = Vec::new();
            // the fixed-layout verifiers 0x0026 and 0x0114: fixed gas, no per-word charge
            if self.pq_fixed_verify {
                for v in pq_devnet::FIXED_VERIFIERS.iter() {
                    let mut e = v.listed();
                    e.base_gas = pq_devnet::base_gas(v.info, true);
                    e.word_gas = 0;
                    e.input = if v.address == pq_devnet::MLDSA87_ADDRESS {
                        "message(32) || signature || publicKey"
                    } else {
                        "publicKey || message(32) || signature"
                    };
                    out.push(e);
                }
            }
            // the generic PQ_VERIFY at 0x0101: ABI input, and a base gas that depends on the
            // scheme id (5,000 flat on a malformed or unknown-scheme input), so the entry
            // states no single base gas
            if self.pq_verify {
                out.push(PqVerifyPrecompile {
                    name: "PQ_VERIFY",
                    address: pq_devnet::PQ_VERIFY_ADDRESS,
                    scheme_id: 0,
                    public_key: 0,
                    signature: 0,
                    base_gas: 0,
                    word_gas: 6,
                    gas_is_placeholder: true,
                    input: "abi.encode(uint256 schemeId, bytes publicKey, bytes message, bytes signature)",
                });
            }
            if self.pq_devnet {
                out.extend(pq_devnet::VERIFIERS.iter().map(pq_devnet::Verifier::listed));
            }
            out.sort_by_key(|e| e.address);
            out
        }
        #[cfg(not(feature = "pq-devnet"))]
        Vec::new()
    }

    /// Addresses geth warms in the access list: `ActivePrecompiles`. It does not list the XDCx
    /// precompiles (geth `contracts_xdc.go:109-125`).
    pub fn warm(&self) -> BTreeSet<Address> {
        self.warm_of(&self.build())
    }

    fn warm_of(&self, set: &Precompiles) -> BTreeSet<Address> {
        let xdcx = [
            XDCX_RING_VERIFIER,
            XDCX_BULLETPROOF,
            XDCX_LAST_PRICE,
            XDCX_EPOCH_PRICE,
        ];
        let mut s: BTreeSet<Address> = set.addresses().copied().collect();
        s.retain(|a| !xdcx.contains(a));
        s
    }

    /// Run one precompile with unlimited gas; `None` if the address is not a precompile here.
    pub fn run(&self, address: &Address, input: &[u8]) -> Option<PrecompileResult> {
        self.build()
            .get(address)
            .map(|p| p.execute(input, u64::MAX, 0))
    }

    /// What a call with `gas_limit` gas to the precompile at `address` ends in on revm, as the
    /// frame sees it (any halt burns all gas, so it carries no gas); `None` if the address is not
    /// a precompile here. The engine-neutral form of [`Self::run`], for comparing backends.
    pub fn call(&self, address: &Address, input: &[u8], gas_limit: u64) -> Option<Outcome> {
        let out = match self.build().get(address)?.execute(input, gas_limit, 0) {
            Ok(out) => out,
            Err(_) => return Some(Outcome::Fatal),
        };
        let r = to_interpreter_result(out, gas_limit);
        let used = gas_limit - r.gas.remaining();
        Some(match r.result {
            InstructionResult::Return => Outcome::Success(used, r.output),
            InstructionResult::Revert => Outcome::Revert(used, r.output),
            _ => Outcome::Halt,
        })
    }
}

/// How a precompile call ends, engine-neutral ([`PrecompileRow::call`] on revm,
/// `evm2_precompiles::call` on evm2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Gas used and output.
    Success(u64, Bytes),
    /// Gas used and output.
    Revert(u64, Bytes),
    /// Out of gas or any other halt: all gas is burnt.
    Halt,
    /// An error that stops block processing.
    Fatal,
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
    set: std::sync::Arc<Precompiles>,
    warm: AddressSet,
    row: PrecompileRow,
    /// dest -> original address, for eth_simulateV1 `movePrecompileToAddress`.
    remaps: std::collections::HashMap<alloy_primitives::Address, alloy_primitives::Address>,
    /// Original addresses that have been moved away.
    removed: std::collections::HashSet<alloy_primitives::Address>,
    /// EIP-8141 at `7188434ff8a8` (`proofFramesTime`): a message call to a claim-only protocol
    /// verifier address halts in the called context. The addresses are not warmed.
    claim_only: bool,
    /// With `claim_only`: the profile that fixes which addresses are protocol verifiers.
    claim_profile: crate::frame::Profile,
}

/// results of the pure, input-priced precompiles, shared by every execution of the process.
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

    /// The engine a cached result was computed on. Each engine has its own entries, so a
    /// `--exec.diff` run (both engines on the same transaction) never answers one engine with the
    /// other's result and so cannot hide a divergence.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Engine {
        Revm,
        #[cfg_attr(not(feature = "evm2-backend"), allow(dead_code))]
        Evm2,
    }

    /// What a hit returns: the row it was computed under (compared on a hit, so a repricing never
    /// reuses another row's result), the regular gas charged and the output.
    type Entry = (PrecompileRow, u64, Bytes);
    /// Per engine and address, so a lookup by input slice copies nothing.
    type Map = HashMap<(Engine, Address), HashMap<Bytes, Entry>>;

    /// Locks the cache is split over, so that block import, RPC and tracing threads rarely meet.
    const SHARDS: usize = 16; // a power of two: `shard` takes 4 bits of the hash

    #[derive(Default)]
    struct Gens {
        cur: Map,
        cur_bytes: usize,
        old: Map,
    }

    static CACHE: [Mutex<Option<Gens>>; SHARDS] = [const { Mutex::new(None) }; SHARDS];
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

    /// The shard of a call: the address and the first 32 bytes of the input (an ECRECOVER message
    /// hash, a SHA-256 preimage start), which are well spread.
    fn shard(a: &Address, input: &[u8]) -> &'static Mutex<Option<Gens>> {
        let mut h = 0xcbf2_9ce4_8422_2325u64 ^ u64::try_from(input.len()).unwrap_or(0);
        for b in a.as_slice().iter().chain(input.iter().take(32)) {
            h = (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
        }
        // the high bits of a multiplicative hash mix best
        &CACHE[usize::try_from((h >> 32) % 16).unwrap_or(0) % SHARDS]
    }

    pub(crate) fn get(
        engine: Engine,
        row: PrecompileRow,
        a: Address,
        input: &[u8],
    ) -> Option<(u64, Bytes)> {
        let mut g = shard(&a, input).lock().unwrap_or_else(|e| e.into_inner());
        let g = g.get_or_insert_with(Gens::default);
        let k = (engine, a);
        if let Some((r, gas, out)) = g.cur.get(&k).and_then(|m| m.get(input)) {
            if *r == row {
                HITS.fetch_add(1, Ordering::Relaxed);
                return Some((*gas, out.clone()));
            }
        } else if let Some((r, gas, out)) = g.old.get_mut(&k).and_then(|m| m.remove(input)) {
            if r == row {
                HITS.fetch_add(1, Ordering::Relaxed);
                insert(g, k, Bytes::copy_from_slice(input), (r, gas, out.clone()));
                return Some((gas, out));
            }
        }
        MISSES.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Keeps a successful result; `input` is moved into the entry.
    pub(crate) fn put(
        engine: Engine,
        row: PrecompileRow,
        a: Address,
        input: Bytes,
        gas: u64,
        out: Bytes,
    ) {
        let mut g = shard(&a, &input).lock().unwrap_or_else(|e| e.into_inner());
        insert(
            g.get_or_insert_with(Gens::default),
            (engine, a),
            input,
            (row, gas, out),
        );
    }

    fn insert(g: &mut Gens, k: (Engine, Address), input: Bytes, v: Entry) {
        // each shard holds its share of a generation
        let size = input.len() + v.2.len() + 64;
        if g.cur_bytes + size > GEN_BYTES / SHARDS {
            g.old = std::mem::take(&mut g.cur);
            g.cur_bytes = 0;
        }
        g.cur_bytes += size;
        g.cur.entry(k).or_default().insert(input, v);
    }
}

impl XdcPrecompiles {
    /// The set of a row is built once per process; an EVM clones the `Arc` and the small warm set,
    /// so `apply_moves` (state overrides) never touches the shared one.
    pub fn new(row: &PrecompileRow) -> Self {
        type Built = (std::sync::Arc<Precompiles>, AddressSet);
        static ROWS: std::sync::RwLock<Option<std::collections::HashMap<PrecompileRow, Built>>> =
            std::sync::RwLock::new(None);
        if let Some(b) = ROWS
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|m| m.get(row))
        {
            return Self::from_built(row, b.clone());
        }
        let set = row.build();
        let mut warm = AddressSet::default();
        for a in row.warm_of(&set) {
            warm.insert(a);
        }
        let b = (std::sync::Arc::new(set), warm);
        ROWS.write()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert_with(Default::default)
            .entry(*row)
            .or_insert(b.clone());
        Self::from_built(row, b)
    }

    fn from_built(
        row: &PrecompileRow,
        (set, warm): (std::sync::Arc<Precompiles>, AddressSet),
    ) -> Self {
        Self {
            set,
            warm,
            row: *row,
            remaps: std::collections::HashMap::new(),
            removed: std::collections::HashSet::new(),
            claim_only: false,
            claim_profile: crate::frame::Profile::Hegota0,
        }
    }

    /// Make the claim-only protocol verifier addresses halt any message call to them (the
    /// proof-frame fork). A proof frame evaluates them natively, never through a call.
    pub fn with_claim_only(mut self, on: bool) -> Self {
        self.claim_only = on;
        self
    }

    /// The profile whose protocol verifier addresses are claim-only (`0x81a2` is none on
    /// [`crate::frame::Profile::Hegota0`]). The default is [`crate::frame::Profile::Hegota0`], the
    /// only profile a Bogota chain selects.
    pub fn with_claim_profile(mut self, p: crate::frame::Profile) -> Self {
        self.claim_profile = p;
        self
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
                // An override of the address without a move: the precompile stops there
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

/// The transient storage key under which an account vouches for the signature in `input`
/// (EIP-8151, EELS `bogota/vm/precompiled_contracts/ecrecover.py`): `keccak256("EIP-8151 vouch"
/// || hash || v || r || s)` over the four words ECRECOVER read, `input` zero-padded to 128 bytes
/// or cut at 128.
pub(crate) fn eip8151_vouch_key(input: &[u8]) -> alloy_primitives::B256 {
    let mut b = Vec::with_capacity(32 + 128);
    b.extend_from_slice(alloy_primitives::keccak256(b"EIP-8151 vouch").as_slice());
    let mut words = [0u8; 128];
    let n = input.len().min(128);
    words[..n].copy_from_slice(&input[..n]);
    b.extend_from_slice(&words);
    alloy_primitives::keccak256(&b)
}

/// EIP-8151 (EELS `bogota/vm/precompiled_contracts/ecrecover.py`): a successful recovery also
/// pays a cold (`cold`, [`PrecompileRow::eip8151_cold`]) or warm (100) access of the recovered
/// account plus 100 for reading its code, and warms it. The account is not loaded when that price
/// does not fit, so an out-of-gas call leaves no access behind. The output is empty when the account holds code that is not an
/// EIP-7702 delegation designation.
fn eip8151_restrict<CTX: ContextTr>(
    context: &mut CTX,
    out: &mut PrecompileOutput,
    gas_limit: u64,
    cold: u64,
    // Bogota: the input, for the vouch an account with code may have made for it
    vouch: Option<&[u8]>,
) -> Result<(), String> {
    use revm::context_interface::journaled_state::JournalLoadError;
    use revm::context_interface::JournalTr;
    const WARM: u64 = 100;
    let recovered = Address::from_slice(&out.bytes[12..]);
    let left = gas_limit.saturating_sub(out.gas_used);
    if left < 2 * WARM {
        out.gas_used = out.gas_used.saturating_add(2 * WARM);
        return Ok(());
    }
    let is_cold = match context
        .journal_mut()
        .load_account_mut_skip_cold_load(recovered, left < cold + WARM)
    {
        Ok(a) => a.is_cold,
        Err(JournalLoadError::ColdLoadSkipped) => {
            out.gas_used = out.gas_used.saturating_add(cold + WARM);
            return Ok(());
        }
        Err(e) => return Err(format!("{e:?}")),
    };
    out.gas_used = out
        .gas_used
        .saturating_add(if is_cold { cold } else { WARM } + WARM);
    let code = context
        .journal_mut()
        .code(recovered)
        .map_err(|e| e.to_string())?
        .data;
    // only `0xef0100`: EIP-8151 rejects an EIP-7851 `0xef0101` (ECDSA-retired) account
    let delegation = code.len() == 23 && code.starts_with(&[0xef, 0x01, 0x00]);
    if !code.is_empty() && !delegation {
        // EIP-8151: code running as the account may have vouched for this signature in its own
        // transient storage; reading it is free
        let vouched = match vouch {
            Some(input) => !context
                .journal_mut()
                .tload(recovered, eip8151_vouch_key(input).into())
                .is_zero(),
            None => false,
        };
        if !vouched {
            out.bytes = Bytes::new();
        }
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
        // EIP-8141: the callee consumes the forwarded gas, the value transfer is rolled back and
        // the caller sees 0, whatever the code or balance at the address
        if self.claim_only
            && crate::frame_claim::is_protocol_verifier_on(
                self.claim_profile,
                inputs.bytecode_address,
            )
        {
            let out = PrecompileOutput::halt(
                PrecompileHalt::Other("claim-only protocol verifier".into()),
                inputs.reservoir,
            );
            return Ok(Some(to_interpreter_result(out, inputs.gas_limit)));
        }
        let Some(addr) = self.lookup(&inputs.bytecode_address) else {
            return Ok(None);
        };
        let Some(p) = self.set.get(&addr) else {
            return Ok(None);
        };
        let input = inputs.input.as_bytes(context);
        let a = addr;
        let restricted_ecrecover = self.row.eip8151_cold().filter(|_| a == ECRECOVER);
        let cacheable = input.len() <= result_cache::MAX_INPUT
            && result_cache::is_pure(&a)
            && restricted_ecrecover.is_none();
        if cacheable {
            if let Some((gas, bytes)) =
                result_cache::get(result_cache::Engine::Revm, self.row, a, &input)
            {
                if gas <= inputs.gas_limit {
                    let out = PrecompileOutput::new(gas, bytes, inputs.reservoir);
                    return Ok(Some(to_interpreter_result(out, inputs.gas_limit)));
                }
            }
        }
        // EIP-8151 with the 2,800 base: the stock 3,000 runs on 200 more gas and is charged 200 less
        let discount = if restricted_ecrecover.is_some() {
            self.row.ecrecover_discount()
        } else {
            0
        };
        let mut out = p
            .execute(
                &input,
                inputs.gas_limit.saturating_add(discount),
                inputs.reservoir,
            )
            .map_err(|e| e.to_string())?;
        if discount != 0 {
            out.gas_used = out.gas_used.saturating_sub(discount);
        }
        if cacheable
            && out.is_success()
            && out.gas_refunded == 0
            && out.state_gas_used == 0
            && out.gas_used <= inputs.gas_limit
        {
            result_cache::put(
                result_cache::Engine::Revm,
                self.row,
                a,
                Bytes::copy_from_slice(&input),
                out.gas_used,
                out.bytes.clone(),
            );
        }
        let vouch = (self.row.bogota && restricted_ecrecover.is_some()).then(|| input.to_vec());
        drop(input);
        if let Some(cold) =
            restricted_ecrecover.filter(|_| out.is_success() && out.bytes.len() == 32)
        {
            eip8151_restrict(context, &mut out, inputs.gas_limit, cold, vouch.as_deref())?;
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
            restricted_ecrecover: false,
            eip8151_base_2800: false,
            pq_devnet: false,
            pq_fixed_verify: false,
            pq_verify: false,
            pq_verify_extended: false,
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
        assert!(matches!(oog.halt_reason(), Some(PrecompileHalt::OutOfGas)));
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

/// The BN254 inverse fast path equals revm's modexp (output, gas, halt) on every row.
#[cfg(test)]
mod modexp_fast {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use proptest::prelude::*;

    type Fast = fn(&[u8], u64, u64) -> PrecompileResult;
    type Slow = revm::precompile::PrecompileEthFn;
    const ROWS: [(Fast, Slow); 3] = [
        (modexp_byzantium, modexp::byzantium_run),
        (modexp_berlin, modexp::berlin_run),
        (modexp_osaka, modexp::osaka_run),
    ];

    fn moduli() -> [U256; 2] {
        [
            U256::from_limbs(Fr::MODULUS.0),
            U256::from_limbs(Fq::MODULUS.0),
        ]
    }

    fn input(base: U256, exp: U256, m: U256) -> Vec<u8> {
        let mut v = Vec::new();
        for x in [U256::from(32); 3].into_iter().chain([base, exp, m]) {
            v.extend(x.to_be_bytes::<32>());
        }
        v
    }

    fn same(input: &[u8], gas_limit: u64) {
        for (fast, slow) in ROWS {
            assert_eq!(
                fast(input, gas_limit, 0),
                Ok(call_eth_precompile(slow, input, gas_limit, 0)),
                "input {} gas {gas_limit}",
                alloy_primitives::hex::encode(input)
            );
        }
    }

    #[test]
    fn edges_and_near_misses() {
        let two = U256::from(2);
        for p in moduli() {
            for base in [
                U256::ZERO,
                U256::from(1),
                two,
                p - U256::from(1),
                p,
                p + U256::from(1),
                p * two,
                U256::MAX,
            ] {
                let v = input(base, p - two, p);
                assert!(bn254_inverse(&v, u64::MAX, modexp::berlin_gas_calc).is_some());
                for g in [0, 199, 200, 499, 500, 1_000, 13_056, 13_057, u64::MAX] {
                    same(&v, g);
                }
                // Not the fast path: other exponents and moduli, short and long inputs.
                for w in [
                    input(base, p - U256::from(1), p),
                    input(base, p - two, p + two),
                ] {
                    assert!(bn254_inverse(&w, u64::MAX, modexp::berlin_gas_calc).is_none());
                    same(&w, u64::MAX);
                }
                same(&v[..191], u64::MAX);
                same(&[v.as_slice(), &[7u8; 5]].concat(), u64::MAX);
            }
        }
    }

    proptest! {
        #[test]
        fn random_bases(base in any::<[u8; 32]>(), which in 0usize..2, gas in any::<u64>()) {
            let p = moduli()[which];
            let v = input(U256::from_be_bytes(base), p - U256::from(2), p);
            same(&v, gas);
            same(&v, u64::MAX);
        }
    }
}

/// The cheaper G2 subgroup check equals ark-bn254's on every kind of curve point, and
/// 0x08 equals revm's (output, gas, halt) on both rows.
#[cfg(test)]
mod bn254_pair_fast {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use ark_bn254::G1Projective;
    use ark_ec::{short_weierstrass::SWCurveConfig, AffineRepr, CurveGroup};
    use proptest::prelude::*;

    /// A point of the twist (any subgroup) from an x coordinate, if x^3 + b is a square.
    fn on_curve(x: Fq2) -> Option<G2Affine> {
        let y = (x * x * x + ark_bn254::g2::Config::COEFF_B).sqrt()?;
        Some(G2Affine::new_unchecked(x, y))
    }

    fn fq2(seed: u64) -> Fq2 {
        Fq2::new(
            Fq::from(seed),
            Fq::from(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15)),
        )
    }

    /// Twist points that are not in G2 and those that are: random points, points of the small
    /// cofactor orders 10069 and 5864401, and those plus a G2 point.
    fn points() -> Vec<G2Affine> {
        let n = Fr::MODULUS;
        // cofactor h = 2q - r = 10069 * 5864401 * c
        let h = U256::from_limbs(Fq::MODULUS.0) * U256::from(2) - U256::from_limbs(n.0);
        let g = G2Projective::generator() * Fr::from(0xdead_beef_u64);
        let mut v = Vec::new();
        for seed in 1..60u64 {
            let Some(q) = on_curve(fq2(seed)) else {
                continue;
            };
            let q = G2Projective::from(q);
            v.push(q);
            v.push(q + g);
            v.push(q.mul_bigint(n.0)); // cofactor part only
            v.push(q.mul_bigint(h.into_limbs())); // in G2
            for f in [10069u64, 5_864_401] {
                let small = q
                    .mul_bigint(n.0)
                    .mul_bigint((h / U256::from(f)).into_limbs());
                v.push(small);
                v.push(small + g);
            }
        }
        v.push(g);
        v.into_iter()
            .filter(|p| !p.is_zero())
            .map(|p| p.into_affine())
            .collect()
    }

    #[test]
    fn subgroup_check_matches_ark() {
        let (mut ins, mut outs) = (0, 0);
        for p in points() {
            assert!(p.is_on_curve());
            let ark = ark_bn254::g2::Config::is_in_correct_subgroup_assuming_on_curve(&p);
            assert_eq!(bn254_g2_in_subgroup(&p), ark, "{p}");
            if ark {
                ins += 1
            } else {
                outs += 1
            }
        }
        assert!(ins > 20 && outs > 100, "in {ins} out {outs}");
    }

    fn enc_g1(p: G1Affine) -> Vec<u8> {
        let (x, y) = p.xy().unwrap_or((Fq::ZERO, Fq::ZERO));
        [x, y]
            .iter()
            .flat_map(|f| f.into_bigint().to_bytes_be())
            .collect()
    }

    fn enc_g2(p: G2Affine) -> Vec<u8> {
        let (x, y) = p.xy().unwrap_or((Fq2::ZERO, Fq2::ZERO));
        [x.c1, x.c0, y.c1, y.c0]
            .iter()
            .flat_map(|f| f.into_bigint().to_bytes_be())
            .collect()
    }

    fn same(input: &[u8], gas_limit: u64) {
        let rows: [(Precompile, revm::precompile::PrecompileFn); 2] = [
            (bn254::pair::BYZANTIUM, bn254_pair_byzantium),
            (bn254::pair::ISTANBUL, bn254_pair_istanbul),
        ];
        for (revm, fast) in rows {
            assert_eq!(
                fast(input, gas_limit, 0),
                revm.execute(input, gas_limit, 0),
                "input {} gas {gas_limit}",
                alloy_primitives::hex::encode(input)
            );
        }
    }

    #[test]
    fn pair_matches_revm() {
        let g1 = G1Affine::generator();
        let g2 = G2Affine::generator();
        let (a, b) = (Fr::from(7u64), Fr::from(1_000_003u64));
        let pair = |p: G1Affine, q: G2Affine| [enc_g1(p), enc_g2(q)].concat();
        let ok = [
            pair((g1 * a).into_affine(), (g2 * b).into_affine()),
            pair((-(G1Projective::from(g1) * (a * b))).into_affine(), g2),
        ]
        .concat();
        let q = G1Affine::zero();
        let mut inputs = vec![
            vec![],
            ok.clone(),
            pair(g1, g2),
            pair(q, g2),
            pair(g1, G2Affine::zero()),
            [ok.clone(), pair(q, G2Affine::zero())].concat(),
            ok[..191].to_vec(),
            [ok.as_slice(), &[0]].concat(),
        ];
        // Off the curve, and field elements >= q in each of the six words.
        let mut off = pair(g1, g2);
        off[63] ^= 1;
        inputs.push(off);
        let mut off = pair(g1, g2);
        off[191] ^= 1;
        inputs.push(off);
        for word in 0..6 {
            for bad in [Fq::MODULUS.to_bytes_be(), vec![0xff; 32]] {
                let mut v = pair(g1, g2);
                v[word * 32..word * 32 + 32].copy_from_slice(&bad);
                inputs.push(v);
            }
        }
        for v in &inputs {
            let k = u64::try_from(v.len() / 192).unwrap();
            for gas in [0, 45_000 + 34_000 * k - 1, 100_000 + 80_000 * k, u64::MAX] {
                same(v, gas);
            }
        }
        for p in points().into_iter().step_by(3) {
            same(&pair(g1, p), u64::MAX);
            same(&pair(q, p), u64::MAX);
            same(&[ok.clone(), pair(g1, p)].concat(), u64::MAX);
        }
    }

    proptest! {
        #[test]
        fn random_words(words in proptest::collection::vec(any::<[u8; 32]>(), 6)) {
            same(&words.concat(), u64::MAX);
        }
    }
}

#[cfg(test)]
mod shared_set_tests {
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

    /// The set of a row is built once and shared; a state override on one EVM must not
    /// reach the next, and the warm set stays the row's `warm()`.
    #[test]
    fn row_set_is_built_once_and_overrides_do_not_leak() {
        let r = row();
        let mut a = XdcPrecompiles::new(&r);
        let b = XdcPrecompiles::new(&r);
        assert!(std::sync::Arc::ptr_eq(&a.set, &b.set), "set built once");
        let want: BTreeSet<Address> = r.warm();
        assert_eq!(b.addresses().into_iter().collect::<BTreeSet<_>>(), want);
        assert!(
            !want.contains(&XDCX_LAST_PRICE),
            "XDCx is executing, not warm"
        );
        assert!(b.set.contains(&XDCX_LAST_PRICE));
        let ec = Address::with_last_byte(1);
        a.apply_moves(&[(ec, Address::with_last_byte(0x77))]);
        assert!(!a.warm.contains(&ec));
        let c = XdcPrecompiles::new(&r);
        assert!(c.warm.contains(&ec), "override did not leak");
        assert!(c.lookup(&ec).is_some());
    }
}

#[cfg(test)]
mod result_cache_tests {
    use super::result_cache::{get, put, stats, Engine};
    use super::*;

    fn row() -> PrecompileRow {
        PrecompileRow {
            byzantium: true,
            istanbul: true,
            prague: false,
            osaka: false,
            modexp_eip2565: true,
            xdcx: false,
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

    /// A hit needs the same engine, address, input and row; another row is a miss, so a
    /// repricing never reuses a result.
    #[test]
    fn a_hit_needs_the_same_engine_address_input_and_row() {
        let sha = Address::with_last_byte(2);
        let input = b"result cache row test, unique to this test";
        put(
            Engine::Revm,
            row(),
            sha,
            Bytes::from_static(input),
            60,
            Bytes::from_static(b"out"),
        );
        assert_eq!(
            get(Engine::Revm, row(), sha, input),
            Some((60, Bytes::from_static(b"out")))
        );
        assert_eq!(get(Engine::Evm2, row(), sha, input), None, "engines apart");
        assert_eq!(
            get(Engine::Revm, row(), Address::with_last_byte(3), input),
            None
        );
        assert_eq!(get(Engine::Revm, row(), sha, b"another input"), None);
        let osaka = PrecompileRow {
            osaka: true,
            ..row()
        };
        assert_eq!(get(Engine::Revm, osaka, sha, input), None, "another row");
    }

    /// Threads hitting and filling the cache together get every result they put, and the
    /// hit and miss counts add up.
    #[test]
    fn threads_share_the_cache_without_losing_results() {
        let sha = Address::with_last_byte(2);
        let before = stats();
        let threads: Vec<_> = (0..8u8)
            .map(|t| {
                std::thread::spawn(move || {
                    for i in 0..200u16 {
                        let input = [&[t][..], &i.to_be_bytes()[..], b"threads test"].concat();
                        let out = Bytes::from(input.clone());
                        assert_eq!(get(Engine::Evm2, row(), sha, &input), None);
                        put(
                            Engine::Evm2,
                            row(),
                            sha,
                            Bytes::from(input.clone()),
                            7,
                            out.clone(),
                        );
                        assert_eq!(get(Engine::Evm2, row(), sha, &input), Some((7, out)));
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("thread");
        }
        let after = stats();
        assert!(after.0 >= before.0 + 1600, "every second lookup hit");
        assert!(after.1 >= before.1 + 1600, "every first lookup missed");
    }
}
