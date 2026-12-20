# Wycheproof ML-DSA-65 verify vectors (G1)

`mldsa_65_verify_test.json` is C2SP/wycheproof `testvectors_v1/mldsa_65_verify_test.json` at commit
`d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9`, unchanged. SHA-256
`1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034`. Licence: Apache-2.0
(C2SP/wycheproof).

210 cases: 79 valid, 131 invalid, 7 with a nonempty context. Invalid classes: infinity norm, boundary
condition, hint encoding, modified signature, invalid context, zero key, key and signature length.

Runner: `crates/xone-pq-profile/tests/mldsa65_wycheproof.rs`. Every case runs through `ml-dsa` 0.1.2 (the
node's decode and verify calls) and `fips204` 0.5.0 with its context. A skipped case fails the count.
Re-run when either library changes version.
