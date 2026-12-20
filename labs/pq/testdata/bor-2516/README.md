# Bor post-quantum precompile vectors (trimmed subset)

Source: `core/vm/testdata/precompiles/mldsa65Verify.json` (365 cases) and `slhdsaSha2128sVerify.json` (79 cases) from
the 0xPolygon/bor post-quantum precompile pull request, head `133a55d9252d4b21c140fe1a3d1507dc71d14493` (an open PR: the files can still change, so the
pins below are what we ran).

| File | sha256 |
|---|---|
| `mldsa65Verify.json` | `a478e1d1f5d2233e43f02afca387d535689b5bac5c1c962a5116d95bf412a88d` |
| `slhdsaSha2128sVerify.json` | `f9b5034d7fd4f0ba1688c198a147bfa5a18d8081d24db0e73643e4c67193838d` |

Licence: the files come from a go-ethereum fork (LGPL-3.0). The cases inside are derived from C2SP Wycheproof
(Apache-2.0), Apple CryptoKit signatures on ephemeral keys, and signatures generated with circl and OpenSSL. Three cases
derived from NIST ACVP-Server are **not** copied here (that repository publishes no licence file); the full local run
below skips them too.

Format: `name <TAB> expected (1 valid, 0 not) <TAB> input hex`, input = `pk || sig || msg`, empty context.
`mldsa65.tsv` (21 rows) runs through the lab precompile `MLDSA65` and `fips204`; `slhdsa-sha2-128s.tsv` (9 rows) runs
through `fips205` (the lab has no SHA2-128s precompile; SHA2-128s is the SLH-DSA id, 0x0004).

Full run (every row except the ACVP-derived ones), with the two Bor files downloaded at the commit above:

    python3 subset.py <dir> --all --out /tmp/bor-all
    PQ_LAB_BOR_MLDSA_TSV=/tmp/bor-all/mldsa65.tsv PQ_LAB_BOR_SLH_TSV=/tmp/bor-all/slhdsa-sha2-128s.tsv \
        cargo test -p pq-lab --release --test bor_vectors

Result on 2026-12-05: 362 of 362 ML-DSA-65 rows and 76 of 76 SLH-DSA-SHA2-128s rows give the same 1/0 as Bor on the
lab precompile and `fips204` (ML-DSA) and on `fips205` (SLH-DSA). Lab only; nothing here activates a scheme.
