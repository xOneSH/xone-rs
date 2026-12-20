# Hybrid signature separability: which verifier accepts a cut-out half (lab, 7 Dec 2026)

Lab only. Nothing here activates an algorithm id or changes a consensus rule, a wire byte or the hybrid framing. `never_active` and `labs/pq/tests/no_ship.rs` are unchanged. This note records test outcomes. It makes no security claim and picks no fix beyond decision A of the digest record, which the test now follows.

## What was tested

`labs/pq/tests/hybrid_separability.rs` builds a real hybrid signature in the [hybrid.md](hybrid.md) framing for each of the 16 `Domain` values: secp256k1 over `keccak256(M')`, and pure ML-DSA-65 (id `0x0002`) over `M' = hybrid_message(..)` with an empty FIPS 204 context. `M'` is `"xone-hybrid-v1" || classical id || pq id || len(tag) || tag || msg`. Before the framing the PQ part signed the bare `msg` with the domain tag as context, and a plain ML-DSA-65 verifier using that tag accepted the cut-out half. Whole, each signature passes `verify_hybrid` under a lab activation rule, and `never_active` refuses it. The test cuts out one half and offers it alone to each verifier context the repo models. Every outcome below is an assertion in the test.

| Half | Verifier context | Outcome |
| --- | --- | --- |
| PQ (ML-DSA-65) | Plain ML-DSA-65 verify over the bare `msg`, context = own tag, any other domain's tag, or empty (`fips204` and `ml-dsa`, the two lab libraries) | refused (accepted before the rule, with the own tag) |
| PQ | Plain ML-DSA-65 verify over `M'`, empty context | accepted: the half is a signature over `M'` and nothing else |
| PQ | Over `M'` with the own tag as context, or `M'` of another domain or id pair | refused |
| PQ | Lab EIP-8355 precompile model `VERIFY_MLDSA65`, input `pk ++ sig ++ msg` ([precompile-lab.md](precompile-lab.md)) | refused (output 0) |
| PQ | Same precompile, input `pk ++ sig ++ M'` | accepted (output 1) |
| PQ, control | Same precompile, same key and message, signed with an empty context | accepted (output 1) |
| Classical (secp256k1) | `xone_primitives::ecrecover`, the seal recovery helper (`r ++ s ++ v`, `v` in 0..=3), over `keccak256(msg)` | refused (recovers another address; accepted before the framing) |
| Classical | EVM ECRECOVER (0x01) precompile function of revm `=43.0.3`, the revm version `crates/xone-evm` pins, input `digest ++ v ++ r ++ s` with a 32-byte `v` of 27 or 28, over `keccak256(msg)` | refused (returns another address) |
| Classical | `Secp256k1Verifier::recover` plus an address compare over `keccak256(msg)` with any of the 16 domains | refused |
| Classical | The same three over `keccak256(M')` | accepted: the half is a signature over `M'` and nothing else |
| Classical | Low-S rule of the typed-transaction path | passes |

Not modelled: a contract calling ECRECOVER inside a full EVM run (the test calls the precompile function directly); the BEP-736 lab precompile (ML-DSA-44 and SLH-DSA only, no ML-DSA-65 row); ids `0x0003`, `0x0004` and `0x0006`, which the test does not cover.

Run: `cargo test -p pq-lab --test hybrid_separability`.

CI runs `cargo test -p pq-lab` in the non-required `pq-lab` job of `.github/workflows/ci.yml`; the named ignored checks run in the `pq-lab-nightly` job.

## Finding

1. The PQ half no longer verifies as a signature over the bare message in any modelled verifier or context. It verifies only over `M'`, which carries the label, the algorithm pair and the domain.
2. The lab EIP-8355 precompile model verifies the PQ half over `M'`, because the context is empty.
3. The classical half signs `keccak256(M')`. Over `keccak256(msg)` the seal helper, revm ECRECOVER and every domain's verifier refuse it; only the digest of `M'` recovers the signer. It is still one 32-byte Keccak-256 digest (decision A). This does not protect an `ecrecover`-only contract from someone who can forge secp256k1 (`pq-tx-type.md` registry-mode warning).
