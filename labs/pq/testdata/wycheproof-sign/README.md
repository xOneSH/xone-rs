# Wycheproof ML-DSA sign vectors (trimmed subset)

Source: C2SP/wycheproof `testvectors_v1/mldsa_{44,65,87}_sign_{seed,noseed}_test.json` at commit
`d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9`. Licence: Apache-2.0.

`mldsa_sign.tsv` keeps, per file, the first plain, ManySteps, BoundaryCondition (seed files only), Randomized,
InvalidContext and key-error case. Cases that carry only `mu` (flag `Internal`) are left out. Regenerate or widen
with `subset.py <dir> [--all]`; run every row with `PQ_LAB_WYCHEPROOF_SIGN_TSV=all.tsv cargo test -p pq-lab --test mldsa_wycheproof_sign`.

Result on 2026-12-05: all 438 non-`Internal` rows pass on `ml-dsa` (seed files) and `fips204` (all files): same
public key, same signature, invalid context and malformed keys refused. Lab only.
