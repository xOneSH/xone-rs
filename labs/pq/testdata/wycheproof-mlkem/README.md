# Wycheproof ML-KEM-768 vectors (trimmed subset)

Source: C2SP/wycheproof `testvectors_v1/mlkem_768_{keygen_seed,encaps,semi_expanded_decaps,}_test.json` at commit
`d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9`. Licence: Apache-2.0.

| File | sha256 |
| --- | --- |
| `mlkem_768_keygen_seed_test.json` | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` |
| `mlkem_768_encaps_test.json` | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` |
| `mlkem_768_semi_expanded_decaps_test.json` | `e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a` |
| `mlkem_768_test.json` | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` |

`mlkem_768.tsv` keeps the first case of each (result, flags, comment) class per file and every `semi_expanded_decaps` case.
It covers keyGen from `d || z`, encapsulation with a fixed message, `ModulusOverflow` encapsulation keys,
`InvalidDecapsulationKey` (a wrong embedded `H(ek)`), malformed key, seed and ciphertext lengths, and the implicit-rejection
rows (`MalleableCiphertext`, `Strcmp`, a flipped ciphertext bit). Regenerate or widen with `subset.py <dir> [--all]`; run
every row with `PQ_LAB_WYCHEPROOF_MLKEM_TSV=all.tsv cargo test -p pq-lab --test mlkem_vectors`.

Result on 2026-12-06: all 577 rows of the four files pass on `fips203` and on aws-lc-rs where it has an equivalent
operation. Lab only.
