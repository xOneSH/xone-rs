// SPDX-License-Identifier: LGPL-3.0-or-later
// Derived from XinFinOrg/XDPoSChain (LGPL-3.0-or-later); see ../NOTICE. A separately licensed component, not under the xOneRS AGPL/commercial terms.
//! The XDCx privacy precompiles: 0x1e verifies a linkable ring signature and 0x28 an
//! aggregated bulletproof range proof.
//!
//! A port of XinFinOrg/XDPoSChain `core/vm/privacy/ringct.go` and `bulletproof.go` with the
//! precompile wrappers in `core/vm/contracts.go:785-829` (`ringSignatureVerifier`,
//! `bulletproofVerifier`), at commit `cb1ef79073c05f50b9df75b1e740387b9d72af99`. Both cost a
//! fixed 100000 gas, return empty output on success and fail (all gas burnt) otherwise. The
//! test vectors in `testdata/` were produced by running that commit's Go code (generator in
//! `testdata/README.md`).

#![forbid(unsafe_code)]

mod bulletproof;
mod curve;
mod ring;

/// `RequiredGas` of both verifiers.
pub const PRIVACY_GAS: u64 = 100_000;

/// 0x1e `ringSignatureVerifier.Run`: `Ok` exactly where XDPoSChain returns no error.
pub fn verify_ring_signature(input: &[u8]) -> Result<(), &'static str> {
    ring::run(input)
}

/// 0x28 `bulletproofVerifier.Run`: `Ok` exactly where XDPoSChain returns no error.
pub fn verify_bulletproof(input: &[u8]) -> Result<(), &'static str> {
    bulletproof::run(input)
}

/// Why a 0x1e or 0x28 call did not succeed. Both burn all gas the call was given. Plain types, so
/// the EVM crate maps them onto its engine without this crate naming one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Halt {
    /// The call was given less than [`PRIVACY_GAS`].
    OutOfGas,
    /// The verifier rejected the input (XDPoSChain returns this error).
    Failed(&'static str),
}

/// 0x1e and 0x28 (XDPoSChain `core/vm/contracts.go:785-829`): fixed 100000 gas, empty output on
/// success; a failed verification is an error, which burns all gas. `Ok` is the gas used.
fn call(
    input: &[u8],
    gas_limit: u64,
    verify: fn(&[u8]) -> Result<(), &'static str>,
) -> Result<u64, Halt> {
    if gas_limit < PRIVACY_GAS {
        return Err(Halt::OutOfGas);
    }
    verify(input).map(|()| PRIVACY_GAS).map_err(Halt::Failed)
}

/// The 0x1e precompile: gas used (output is always empty) or why it halted.
pub fn ring_signature(input: &[u8], gas_limit: u64) -> Result<u64, Halt> {
    call(input, gas_limit, verify_ring_signature)
}

/// The 0x28 precompile: gas used (output is always empty) or why it halted.
pub fn bulletproof(input: &[u8], gas_limit: u64) -> Result<u64, Halt> {
    call(input, gas_limit, verify_bulletproof)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vector {
        kind: String,
        note: String,
        input: String,
        ok: bool,
        #[serde(default)]
        panic: bool,
    }

    /// Valid and mutated ring signatures and bulletproofs with XDPoSChain's verdicts. Where Go
    /// panicked (a node crash), the precompile must fail.
    #[test]
    fn xdposchain_vectors() {
        let vs: Vec<Vector> = serde_json::from_str(include_str!("testdata/vectors.json")).unwrap();
        assert!(vs.len() > 150);
        let mut seen_ok = (0, 0);
        for v in vs {
            let input = alloy_primitives::hex::decode(&v.input).unwrap();
            let got = match v.kind.as_str() {
                "ring" => verify_ring_signature(&input),
                _ => verify_bulletproof(&input),
            };
            let want = v.ok && !v.panic;
            assert_eq!(got.is_ok(), want, "{}: {} ({:?})", v.kind, v.note, got);
            if want {
                if v.kind == "ring" {
                    seen_ok.0 += 1;
                } else {
                    seen_ok.1 += 1;
                }
            }
        }
        assert!(seen_ok.0 >= 5 && seen_ok.1 >= 4, "{seen_ok:?}");
    }

    /// A valid ring signature passes; one flipped byte in the message fails with the
    /// deserialize error (the single verify lives in `deserialize`).
    #[test]
    fn ring_flipped_byte_fails() {
        let vs: Vec<Vector> = serde_json::from_str(include_str!("testdata/vectors.json")).unwrap();
        let v = vs
            .iter()
            .find(|v| v.kind == "ring" && v.ok && !v.panic)
            .unwrap();
        let mut input = alloy_primitives::hex::decode(&v.input).unwrap();
        assert_eq!(verify_ring_signature(&input), Ok(()));
        input[16] ^= 1; // message byte (after numRing and size)
        assert_eq!(
            verify_ring_signature(&input),
            Err("fail to deserialize proof")
        );
    }

    #[derive(serde::Deserialize)]
    struct Golden {
        name: String,
        address: String,
        input: String,
        required_gas: u64,
        output: String,
        error: Option<String>,
        source: String,
    }

    /// Golden vectors from XDPoSChain and geth-XDC test data (each names its source): input to
    /// output, gas and error as XDPoSChain `contracts.go` returns them.
    #[test]
    fn golden_vectors() {
        #[derive(serde::Deserialize)]
        struct File {
            vectors: Vec<Golden>,
        }
        let f: File = serde_json::from_str(include_str!("testdata/golden.json")).unwrap();
        assert_eq!(f.vectors.len(), 6);
        for v in f.vectors {
            assert!(!v.source.is_empty());
            let run = match v.address.as_str() {
                "0x1e" => ring_signature,
                "0x28" => bulletproof,
                a => panic!("{a}"),
            };
            let input = alloy_primitives::hex::decode(&v.input).unwrap();
            assert_eq!(v.required_gas, PRIVACY_GAS, "{}", v.name);
            let out = run(&input, 200_000);
            match v.error {
                None => {
                    assert_eq!(out, Ok(v.required_gas), "{}", v.name);
                    // The wrapper always returns empty output.
                    assert!(v.output.is_empty(), "{}", v.name);
                }
                Some(e) => assert!(matches!(out, Err(Halt::Failed(_))), "{}: want {e}", v.name),
            }
            assert_eq!(
                run(&input, v.required_gas - 1),
                Err(Halt::OutOfGas),
                "{}",
                v.name
            );
        }
    }
}
